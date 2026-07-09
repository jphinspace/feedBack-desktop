// Plugin Manager — handles installation, removal, and updates
// of Slopsmith plugins via git operations.

import { ipcMain } from 'electron';
import { execFile } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';
import { getPluginsDir, restartPython } from './python';

// Run git with an explicit argv array — never via a shell. This removes the
// OS command-injection vector that `exec(`git clone ${gitUrl} ...`)` had:
// gitUrl/name are no longer interpolated into a shell string.
function execFileAsync(file: string, args: string[], cwd?: string): Promise<string> {
    return new Promise((resolve, reject) => {
        execFile(file, args, { cwd, timeout: 60000 }, (error, stdout, stderr) => {
            if (error) reject(new Error(stderr || error.message));
            else resolve(stdout.trim());
        });
    });
}

// Plugin directory names are a single path segment directly under the
// plugins dir. Reject separators, traversal, and leading dot/dash so a
// renderer-supplied `name` can't escape the plugins dir (which would let
// remove/update/install operate on an arbitrary directory).
const SAFE_PLUGIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
function resolveSafePluginDir(pluginsDir: string, name: string): string | null {
    // `name` arrives over IPC and may not be a string; guard before
    // path.resolve (which throws on non-string args).
    if (typeof name !== 'string' || !name || !SAFE_PLUGIN_NAME.test(name)) return null;
    const root = path.resolve(pluginsDir);
    const target = path.resolve(root, name);
    const rel = path.relative(root, target);
    if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel) || rel.includes(path.sep)) {
        return null;
    }
    return target;
}

// Require a well-formed https:// URL with a hostname so a renderer can't
// point git at a local path / file:// / ext:: transport (or a malformed
// `https:///` with no host). Parsing with URL also rejects whitespace and
// junk a bare prefix regex would let through. (Shell injection is already
// gone via execFile — this is transport/host hardening.)
function isValidGitUrl(url: string): boolean {
    try {
        const u = new URL(url);
        return u.protocol === 'https:' && u.hostname.length > 0;
    } catch {
        return false;
    }
}

interface InstalledPlugin {
    name: string;
    path: string;
    hasGit: boolean;
    manifest: any | null;
    version: string;
}

// Some plugin repos nest the real plugin one level down instead of at the
// repo root (e.g. feedpak-naming-plugin/feedpak_naming/plugin.json) — a
// clone of just the repo root leaves plugin.json nowhere the Python loader
// looks. See findNestedPluginDir below.
const NESTED_PLUGIN_SCAN_IGNORE = new Set(['.git', '.github', 'node_modules']);

// Returns the one immediate subdirectory of `dir` that carries plugin.json,
// or null if there isn't exactly one (ambiguous).
export function findNestedPluginDir(dir: string): string | null {
    let entries: fs.Dirent[];
    try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
        return null;
    }
    // isDirectory() on a Dirent reflects the raw entry type and is false for
    // a symlink (even one resolving to a directory), so a malicious repo
    // can't use a symlinked "directory" here to point findNestedPluginDir
    // outside the clone. plugin.json itself is checked with lstatSync
    // (not existsSync) for the same reason — a symlinked plugin.json could
    // otherwise pull in an arbitrary local file's contents.
    const candidates = entries
        .filter((e) => e.isDirectory() && !NESTED_PLUGIN_SCAN_IGNORE.has(e.name))
        .map((e) => path.join(dir, e.name))
        .filter((p) => {
            try {
                return fs.lstatSync(path.join(p, 'plugin.json')).isFile();
            } catch {
                return false;
            }
        });
    return candidates.length === 1 ? candidates[0] : null;
}

// Git working-tree root for a plugin directory — the symlink's resolved
// parent for a nested install (see installPlugin), otherwise itself.
function gitRootFor(pluginPath: string): string {
    try {
        if (fs.lstatSync(pluginPath).isSymbolicLink()) {
            return path.dirname(fs.realpathSync(pluginPath));
        }
    } catch { /* fall through */ }
    return pluginPath;
}

export async function listInstalledPlugins(): Promise<InstalledPlugin[]> {
    const pluginsDir = getPluginsDir();
    const plugins: InstalledPlugin[] = [];

    if (!fs.existsSync(pluginsDir)) return plugins;

    const entries = fs.readdirSync(pluginsDir, { withFileTypes: true });
    for (const entry of entries) {
        if (entry.name.startsWith('.')) continue;

        const pluginPath = path.join(pluginsDir, entry.name);

        // Accept real directories and symlinks that resolve to a directory.
        // The README documents symlinking a plugin repo into the plugins
        // dir, but Dirent.isDirectory() is false for a symlink-to-dir, so
        // stat the resolved path instead. statSync throws on a broken
        // symlink (or unreadable entry) — skip those.
        let isDir = false;
        try {
            isDir = fs.statSync(pluginPath).isDirectory();
        } catch { /* broken symlink or unreadable entry */ }
        if (!isDir) continue;
        const manifestPath = path.join(pluginPath, 'plugin.json');
        const gitRoot = gitRootFor(pluginPath);
        const gitDir = path.join(gitRoot, '.git');

        let manifest = null;
        try {
            if (fs.existsSync(manifestPath)) {
                manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
            }
        } catch { /* invalid manifest */ }

        let version = manifest?.version || 'unknown';

        // Try to get git version info
        if (fs.existsSync(gitDir)) {
            try {
                const hash = await execFileAsync('git', ['rev-parse', '--short', 'HEAD'], gitRoot);
                version = `${version} (${hash})`;
            } catch { /* not a git repo */ }
        }

        plugins.push({
            name: entry.name,
            path: pluginPath,
            hasGit: fs.existsSync(gitDir),
            manifest,
            version,
        });
    }

    return plugins;
}

export async function installPlugin(gitUrl: string, name?: string): Promise<{ success: boolean; message: string }> {
    const pluginsDir = getPluginsDir();

    if (typeof gitUrl !== 'string' || !isValidGitUrl(gitUrl)) {
        return { success: false, message: 'Invalid git URL — only https:// remotes are allowed' };
    }

    // Derive directory name from URL if not provided
    if (!name) {
        // https://github.com/user/slopsmith-plugin-foo.git -> slopsmith-plugin-foo
        const urlParts = gitUrl.replace(/\.git$/, '').split('/');
        name = urlParts[urlParts.length - 1] || 'plugin';
    }

    const targetDir = resolveSafePluginDir(pluginsDir, name);
    if (!targetDir) {
        return { success: false, message: `Invalid plugin name "${name}"` };
    }

    if (fs.existsSync(targetDir)) {
        return { success: false, message: `Plugin directory "${name}" already exists` };
    }

    try {
        await execFileAsync('git', ['clone', gitUrl, targetDir]);

        // No plugin.json at the root — symlink in the nested plugin folder
        // (if any) so the Python loader can find it. The clone itself stays
        // put; the loader ignores directories with no manifest.
        const manifestPath = path.join(targetDir, 'plugin.json');
        if (!fs.existsSync(manifestPath)) {
            const nested = findNestedPluginDir(targetDir);
            if (nested) {
                const linkName = path.basename(nested);
                const linkPath = resolveSafePluginDir(pluginsDir, linkName);
                if (!linkPath) {
                    fs.rmSync(targetDir, { recursive: true });
                    return { success: false, message: `Plugin subfolder name "${linkName}" is invalid` };
                }
                if (fs.existsSync(linkPath)) {
                    fs.rmSync(targetDir, { recursive: true });
                    return { success: false, message: `Plugin directory "${linkName}" already exists` };
                }
                fs.symlinkSync(nested, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
                return { success: true, message: `Installed "${linkName}" successfully. Restart to activate.` };
            }
            console.warn(`[plugins] Warning: ${name} has no plugin.json (checked its root and one level down) — may not be a valid Slopsmith plugin`);
        }

        return { success: true, message: `Installed "${name}" successfully. Restart to activate.` };
    } catch (e: any) {
        // Clean up failed clone
        try { fs.rmSync(targetDir, { recursive: true }); } catch { /* ignore */ }
        return { success: false, message: `Failed to clone: ${e.message}` };
    }
}

export async function removePlugin(name: string): Promise<{ success: boolean; message: string }> {
    const pluginsDir = getPluginsDir();
    const targetDir = resolveSafePluginDir(pluginsDir, name);
    if (!targetDir) {
        return { success: false, message: `Invalid plugin name "${name}"` };
    }

    if (!fs.existsSync(targetDir)) {
        return { success: false, message: `Plugin "${name}" not found` };
    }

    // A nested-shape install (see installPlugin) is a symlink into a wrapper
    // clone under pluginsDir — remove that too so it doesn't linger as an
    // orphan. realpath both sides: gitRootFor resolves through
    // fs.realpathSync, which can normalize pluginsDir itself too (e.g.
    // macOS's /var -> /private/var).
    const gitRoot = gitRootFor(targetDir);
    const realPluginsDir = fs.realpathSync(pluginsDir);
    const wrapperDir = gitRoot !== targetDir && path.dirname(gitRoot) === realPluginsDir ? gitRoot : null;

    try {
        fs.rmSync(targetDir, { recursive: true });
        if (wrapperDir && fs.existsSync(wrapperDir)) fs.rmSync(wrapperDir, { recursive: true });
        return { success: true, message: `Removed "${name}". Restart to take effect.` };
    } catch (e: any) {
        return { success: false, message: `Failed to remove: ${e.message}` };
    }
}

export async function updatePlugin(name: string): Promise<{ success: boolean; message: string }> {
    const pluginsDir = getPluginsDir();
    const targetDir = resolveSafePluginDir(pluginsDir, name);
    if (!targetDir) {
        return { success: false, message: `Invalid plugin name "${name}"` };
    }

    if (!fs.existsSync(targetDir)) {
        return { success: false, message: `Plugin "${name}" not found` };
    }

    const gitRoot = gitRootFor(targetDir);
    if (!fs.existsSync(path.join(gitRoot, '.git'))) {
        return { success: false, message: `Plugin "${name}" is not a git repository — cannot update` };
    }

    try {
        const output = await execFileAsync('git', ['pull'], gitRoot);
        if (output.includes('Already up to date')) {
            return { success: true, message: `"${name}" is already up to date` };
        }
        return { success: true, message: `Updated "${name}". Restart to activate changes.` };
    } catch (e: any) {
        return { success: false, message: `Failed to update: ${e.message}` };
    }
}

export function initPluginManager(): void {
    ipcMain.handle('plugins:listInstalled', async () => {
        return await listInstalledPlugins();
    });

    ipcMain.handle('plugins:install', async (_event, gitUrl: string, name?: string) => {
        return await installPlugin(gitUrl, name);
    });

    ipcMain.handle('plugins:remove', async (_event, name: string) => {
        return await removePlugin(name);
    });

    ipcMain.handle('plugins:update', async (_event, name: string) => {
        return await updatePlugin(name);
    });

    ipcMain.handle('plugins:restart', () => {
        restartPython();
        return { success: true, message: 'Restarting server...' };
    });
}
