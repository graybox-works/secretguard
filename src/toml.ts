// The part of TOML needed to read gitleaks rule files: comments, key = value, [table], [[array of tables]] (including [[rules.allowlists]] hanging under the previous rule),
// strings ('single quotes', '''triple single quotes''', "double quotes", """triple double quotes"""), numbers, booleans, arrays (may span lines, may nest, may have a trailing comma), { inline tables }.
// Anything not understood is an error right away (with line number), no guessing: misreading a rule is worse than not being able to read it.

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable
export type TomlTable = { [key: string]: TomlValue }

class Reader {
  pos = 0
  readonly src: string
  constructor(src: string) {
    this.src = src
  }

  fail(what: string): never {
    const line = this.src.slice(0, this.pos).split('\n').length
    throw new Error(`TOML 第 ${line} 行：${what}`)
  }

  peek(n = 1): string {
    return this.src.substr(this.pos, n)
  }

  eof(): boolean {
    return this.pos >= this.src.length
  }

  // skip whitespace and comments; when newlines is true, skip newlines too
  skip(newlines: boolean): void {
    for (;;) {
      const c = this.src[this.pos]
      if (c === ' ' || c === '\t' || c === '\r') this.pos += 1
      else if (c === '\n' && newlines) this.pos += 1
      else if (c === '#') {
        const end = this.src.indexOf('\n', this.pos)
        this.pos = end < 0 ? this.src.length : end
      } else return
    }
  }

  key(): string[] {
    const parts: string[] = []
    for (;;) {
      this.skip(false)
      const c = this.peek()
      if (c === '"' || c === "'") parts.push(this.string())
      else {
        const m = /^[A-Za-z0-9_-]+/.exec(this.src.slice(this.pos, this.pos + 200))
        if (!m) this.fail('这里该是键名')
        parts.push(m[0])
        this.pos += m[0].length
      }
      this.skip(false)
      if (this.peek() !== '.') return parts
      this.pos += 1
    }
  }

  string(): string {
    if (this.peek(3) === "'''") return this.until("'''", 3, false)
    if (this.peek(3) === '"""') return this.until('"""', 3, true)
    if (this.peek() === "'") return this.until("'", 1, false)
    if (this.peek() === '"') return this.until('"', 1, true)
    return this.fail('这里该是字符串')
  }

  until(close: string, open: number, escapes: boolean): string {
    this.pos += open
    // the newline right after the opening triple quote is not content
    if (open === 3 && this.peek() === '\n') this.pos += 1
    else if (open === 3 && this.peek(2) === '\r\n') this.pos += 2
    let out = ''
    for (;;) {
      if (this.eof()) this.fail('字符串没有收尾')
      if (this.src.startsWith(close, this.pos)) {
        // extra quotes such as in '''…'''' belong to the content
        if (open === 3) {
          let extra = 0
          while (this.src[this.pos + 3 + extra] === close[0] && extra < 2) extra += 1
          out += close[0]!.repeat(extra)
          this.pos += 3 + extra
        } else this.pos += 1
        return out
      }
      const c = this.src[this.pos]!
      if (c === '\n' && open === 1) this.fail('单行字符串里有换行')
      if (escapes && c === '\\') {
        out += this.escape()
        continue
      }
      out += c
      this.pos += 1
    }
  }

  escape(): string {
    const c = this.src[this.pos + 1]
    const simple: Record<string, string> = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\', e: '\x1b' }
    if (c !== undefined && c in simple) {
      this.pos += 2
      return simple[c]!
    }
    if (c === 'u' || c === 'U') {
      const len = c === 'u' ? 4 : 8
      const hex = this.src.substr(this.pos + 2, len)
      if (!new RegExp(`^[0-9A-Fa-f]{${len}}$`).test(hex)) this.fail('\\u 后面该是十六进制数')
      this.pos += 2 + len
      return String.fromCodePoint(parseInt(hex, 16))
    }
    if (c === '\n' || c === '\r' || c === ' ' || c === '\t') {
      // backslash at end of line: swallow the whitespace and newlines after it
      this.pos += 1
      while (/\s/.test(this.peek())) this.pos += 1
      return ''
    }
    return this.fail(`不认识的转义 \\${c ?? ''}`)
  }

  value(): TomlValue {
    this.skip(false)
    const c = this.peek()
    if (c === '"' || c === "'") return this.string()
    if (c === '[') {
      this.pos += 1
      const list: TomlValue[] = []
      for (;;) {
        this.skip(true)
        if (this.peek() === ']') {
          this.pos += 1
          return list
        }
        list.push(this.value())
        this.skip(true)
        if (this.peek() === ',') this.pos += 1
        else if (this.peek() !== ']') this.fail('数组里该是逗号或 ]')
      }
    }
    if (c === '{') {
      this.pos += 1
      const table: TomlTable = {}
      for (;;) {
        this.skip(false)
        if (this.peek() === '}') {
          this.pos += 1
          return table
        }
        const path = this.key()
        if (this.peek() !== '=') this.fail('行内表里该是 =')
        this.pos += 1
        assign(table, path, this.value(), this)
        this.skip(false)
        if (this.peek() === ',') this.pos += 1
        else if (this.peek() !== '}') this.fail('行内表里该是逗号或 }')
      }
    }
    const m = /^[^\s,\]}#]+/.exec(this.src.slice(this.pos, this.pos + 80))
    if (!m) this.fail('这里该是值')
    const word = m[0]
    this.pos += word.length
    if (word === 'true') return true
    if (word === 'false') return false
    const plain = word.replace(/_/g, '')
    if (/^[+-]?(\d+(\.\d+)?([eE][+-]?\d+)?|0x[0-9A-Fa-f]+|0o[0-7]+|0b[01]+)$/.test(plain)) return Number(plain)
    // dates and the like are kept as strings (the rule files do not use them)
    if (/^\d{4}-\d{2}-\d{2}/.test(word)) return word
    return this.fail(`不认识的值「${word.slice(0, 20)}」`)
  }
}

function assign(table: TomlTable, path: string[], value: TomlValue, r: Reader): void {
  let at = table
  for (const part of path.slice(0, -1)) at = child(at, part, r)
  const last = path[path.length - 1]!
  if (Object.prototype.hasOwnProperty.call(at, last)) r.fail(`键「${last}」写了两次`)
  at[last] = value
}

// Go down one level: if it is an array of tables, land on its last item ([[rules.allowlists]] hangs under the nearest [[rules]])
function child(at: TomlTable, part: string, r: Reader): TomlTable {
  const got = Object.prototype.hasOwnProperty.call(at, part) ? at[part] : undefined
  if (got === undefined) {
    const made: TomlTable = {}
    at[part] = made
    return made
  }
  if (Array.isArray(got)) {
    const tail = got[got.length - 1]
    if (tail === undefined || typeof tail !== 'object' || Array.isArray(tail)) r.fail(`「${part}」不是表数组`)
    return tail as TomlTable
  }
  if (typeof got !== 'object') r.fail(`「${part}」已经是个值，不能再当表`)
  return got as TomlTable
}

export function parseToml(src: string): TomlTable {
  const r = new Reader(src.replace(/^﻿/, ''))
  const root: TomlTable = {}
  let at = root
  for (;;) {
    r.skip(true)
    if (r.eof()) return root
    if (r.peek(2) === '[[') {
      r.pos += 2
      const path = r.key()
      if (r.peek(2) !== ']]') r.fail('表数组名后面该是 ]]')
      r.pos += 2
      let parent = root
      for (const part of path.slice(0, -1)) parent = child(parent, part, r)
      const name = path[path.length - 1]!
      const list = Object.prototype.hasOwnProperty.call(parent, name) ? parent[name] : undefined
      const made: TomlTable = {}
      if (list === undefined) parent[name] = [made]
      else if (Array.isArray(list)) list.push(made)
      else r.fail(`「${name}」不是表数组`)
      at = made
    } else if (r.peek() === '[') {
      r.pos += 1
      const path = r.key()
      if (r.peek() !== ']') r.fail('表名后面该是 ]')
      r.pos += 1
      at = root
      for (const part of path) at = child(at, part, r)
    } else {
      const path = r.key()
      if (r.peek() !== '=') r.fail('键后面该是 =')
      r.pos += 1
      assign(at, path, r.value(), r)
    }
    r.skip(false)
    if (!r.eof() && r.peek() !== '\n') r.fail('一行只能写一个键值')
  }
}
