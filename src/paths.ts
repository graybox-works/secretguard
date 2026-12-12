// Path normalization and comparison: does not touch the file system, only turns the various forms (~, $HOME, backslashes, Git Bash /c/…, relative paths) into one form.

export const slash = (p: string): string => p.replace(/\\/g, '/')

export const isWindowsPath = (p: string): boolean => /^[A-Za-z]:[\\/]/.test(p) || p.includes('\\')

// Turn into an absolute path (forward slashes, . and .. removed, no trailing slash). When win is true, /c/x, /cygdrive/c/x and /mnt/c/x are treated as C:/x.
export function resolvePath(cwd: string, raw: string, home: string, win: boolean): string {
  let p = slash(raw.trim().replace(/^["'`]|["'`]$/g, ''))
  const h = slash(home)
  if (h !== '') {
    p = p
      .replace(/^~(?=\/|$)/, h)
      .replace(/^\$\{?HOME\}?(?=\/|$)/, h)
      .replace(/^%USERPROFILE%(?=\/|$)/i, h)
      .replace(/^\$env:USERPROFILE(?=\/|$)/i, h)
      .replace(/^\$\{?USERPROFILE\}?(?=\/|$)/, h)
  }
  if (win) {
    const m = /^\/(?:cygdrive\/|mnt\/)?([A-Za-z])(\/.*|$)/.exec(p)
    if (m) p = `${m[1]!.toUpperCase()}:${m[2] === '' ? '/' : m[2]}`
  }
  const abs = /^[A-Za-z]:\//.test(p) || p.startsWith('/')
  const full = abs ? p : `${slash(cwd).replace(/\/+$/, '')}/${p}`
  const drive = /^[A-Za-z]:/.exec(full)?.[0] ?? ''
  const parts: string[] = []
  for (const seg of full.slice(drive.length).split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') parts.pop()
    else parts.push(seg)
  }
  return `${drive.toUpperCase()}/${parts.join('/')}`
}

// key for comparison: case-insensitive on Windows
export const pathKey = (abs: string, win: boolean): string => (win ? abs.toLowerCase() : abs)

export const baseOf = (p: string): string => slash(p).split('/').pop() ?? ''

export const dirOf = (p: string): string => {
  const s = slash(p)
  const at = s.lastIndexOf('/')
  return at <= 0 ? s.slice(0, at + 1) : /^[A-Za-z]:$/.test(s.slice(0, at)) ? s.slice(0, at + 1) : s.slice(0, at)
}

// form relative to the project root (relative only when under the root, otherwise as is)
export const relTo = (root: string, abs: string, win: boolean): string => {
  const r = slash(root).replace(/\/+$/, '')
  return pathKey(abs, win).startsWith(`${pathKey(r, win)}/`) ? abs.slice(r.length + 1) : abs
}

// form for humans: paths in the project are written relative, those under the user directory as ~/… (so the user name is not leaked), others as is
export const showPath = (root: string, home: string, abs: string, win: boolean): string => {
  const rel = relTo(root, abs, win)
  if (rel !== abs) return rel
  const h = slash(home).replace(/\/+$/, '')
  return h !== '' && pathKey(abs, win).startsWith(`${pathKey(h, win)}/`) ? `~/${abs.slice(h.length + 1)}` : abs
}

// the last two segments of a path (.aws/credentials, .ssh/id_rsa): enough to tell which file it is without knowing which drive it is on
export const tailOf = (abs: string): string => slash(abs).split('/').slice(-2).join('/')
