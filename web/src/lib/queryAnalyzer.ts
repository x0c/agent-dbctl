export type QueryFamily = 'sql' | 'document' | 'kv'

export type StatementCategory = 'destructive' | 'ddl' | 'write' | 'admin' | 'txn' | 'read' | 'other'

export type StatementWarning = 'no_where' | 'destructive'

export interface AnalyzedStatement {
  index: number
  type: string
  category: StatementCategory
  tables: string[]
  warnings: StatementWarning[]
  preview: string
  startLine: number
  endLine: number
  lineCount: number
  startOffset: number
  endOffset: number
}

export interface QueryAnalysis {
  family: QueryFamily
  lineCount: number
  byteSize: number
  isSingleLongLine: boolean
  statements: AnalyzedStatement[]
  counts: {
    destructive: number
    ddl: number
    write: number
    read: number
    admin: number
    txn: number
    other: number
    noWhere: number
  }
}

export type CodeTokenKind =
  | 'keyword'
  | 'string'
  | 'number'
  | 'comment'
  | 'ident'
  | 'fn'
  | 'operator'
  | 'plain'

export interface CodeToken {
  kind: CodeTokenKind
  text: string
}

export interface LexLineState {
  blockDepth: number
  inSingle: boolean
  dollarTag: string
}

const DOCUMENT_ENGINES = new Set(['mongodb', 'elasticsearch', 'easysearch'])
const KV_ENGINES = new Set(['redis'])

export function detectQueryFamily(engine: string): QueryFamily {
  const norm = (engine || '').trim().toLowerCase()
  if (DOCUMENT_ENGINES.has(norm)) return 'document'
  if (KV_ENGINES.has(norm)) return 'kv'
  return 'sql'
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes >= 10 * 1024 ? 0 : 1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function parseDollarTagAt(s: string, idx: number): string | null {
  if (idx + 1 >= s.length || s[idx] !== '$') return null
  if (s[idx + 1] === '$') return '$$'
  const max = Math.min(s.length, idx + 64)
  for (let i = idx + 1; i < max; i++) {
    const ch = s[i]
    if (ch === '$') return s.slice(idx, i + 1)
    if (!/[A-Za-z0-9_]/.test(ch)) return null
  }
  return null
}

function isIdentChar(ch: string): boolean {
  return /[A-Za-z0-9_$]/.test(ch)
}

interface RawToken {
  kind: 'word' | 'string' | 'ident' | 'number' | 'comment' | 'punct' | 'ws'
  text: string
  upper: string
  start: number
  end: number
  line: number
}

const BACKSLASH_ESCAPE_ENGINES = new Set(['mysql', 'mariadb', 'tidb', 'clickhouse', 'tdengine', 'taos'])

function engineUsesBackslashEscapes(engine: string): boolean {
  return BACKSLASH_ESCAPE_ENGINES.has((engine || '').trim().toLowerCase())
}

function scanSQLTokens(sql: string, backslashEscapes = false): RawToken[] {
  const tokens: RawToken[] = []
  const n = sql.length
  let i = 0
  let line = 1

  const advanceLineCount = (str: string) => {
    for (let k = 0; k < str.length; k++) {
      if (str[k] === '\n') line++
    }
  }

  while (i < n) {
    const ch = sql[i]

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\v' || ch === '\f') {
      const start = i
      const startLine = line
      while (i < n) {
        const c = sql[i]
        if (c !== ' ' && c !== '\t' && c !== '\r' && c !== '\n' && c !== '\v' && c !== '\f') break
        if (c === '\n') line++
        i++
      }
      tokens.push({ kind: 'ws', text: sql.slice(start, i), upper: '', start, end: i, line: startLine })
      continue
    }

    // Line comment (-- or #)
    if ((ch === '-' && i + 1 < n && sql[i + 1] === '-') || ch === '#') {
      const start = i
      const startLine = line
      while (i < n && sql[i] !== '\n') i++
      const text = sql.slice(start, i)
      tokens.push({ kind: 'comment', text, upper: '', start, end: i, line: startLine })
      continue
    }

    // Block comment /* ... */ (supports nesting)
    if (ch === '/' && i + 1 < n && sql[i + 1] === '*') {
      const start = i
      const startLine = line
      let depth = 1
      i += 2
      while (i < n && depth > 0) {
        if (sql[i] === '/' && i + 1 < n && sql[i + 1] === '*') {
          depth++
          i += 2
          continue
        }
        if (sql[i] === '*' && i + 1 < n && sql[i + 1] === '/') {
          depth--
          i += 2
          continue
        }
        if (sql[i] === '\n') line++
        i++
      }
      const text = sql.slice(start, i)
      tokens.push({ kind: 'comment', text, upper: '', start, end: i, line: startLine })
      continue
    }

    // Dollar-quoted string
    if (ch === '$') {
      const tag = parseDollarTagAt(sql, i)
      if (tag) {
        const start = i
        const startLine = line
        i += tag.length
        const closeIdx = sql.indexOf(tag, i)
        if (closeIdx >= 0) {
          i = closeIdx + tag.length
        } else {
          i = n
        }
        const text = sql.slice(start, i)
        advanceLineCount(text)
        tokens.push({ kind: 'string', text, upper: '', start, end: i, line: startLine })
        continue
      }
    }

    // Single-quoted string
    if (ch === "'") {
      const start = i
      const startLine = line
      const prevChar = i > 0 ? sql[i - 1] : ''
      const beforePrev = i > 1 ? sql[i - 2] : ''
      const isEscapePrefix =
        (prevChar === 'E' || prevChar === 'e') && (i === 1 || !isIdentChar(beforePrev))
      const allowBackslash = backslashEscapes || isEscapePrefix
      i++
      while (i < n) {
        if (allowBackslash && sql[i] === '\\' && i + 1 < n) {
          if (sql[i + 1] === '\n') line++
          i += 2
          continue
        }
        if (sql[i] === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            i += 2
            continue
          }
          i++
          break
        }
        if (sql[i] === '\n') line++
        i++
      }
      const text = sql.slice(start, i)
      tokens.push({ kind: 'string', text, upper: '', start, end: i, line: startLine })
      continue
    }

    // Double-quoted or backtick identifier
    if (ch === '"' || ch === '`') {
      const quote = ch
      const start = i
      const startLine = line
      i++
      while (i < n) {
        if (sql[i] === quote) {
          if (i + 1 < n && sql[i + 1] === quote) {
            i += 2
            continue
          }
          i++
          break
        }
        if (sql[i] === '\n') line++
        i++
      }
      const text = sql.slice(start, i)
      tokens.push({ kind: 'ident', text, upper: text.toUpperCase(), start, end: i, line: startLine })
      continue
    }

    // Number literal
    if (/[0-9]/.test(ch)) {
      const start = i
      const startLine = line
      while (i < n && /[0-9A-Za-z_.]/.test(sql[i])) i++
      const text = sql.slice(start, i)
      tokens.push({ kind: 'number', text, upper: '', start, end: i, line: startLine })
      continue
    }

    // Word / identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i
      const startLine = line
      while (i < n && isIdentChar(sql[i])) i++
      const text = sql.slice(start, i)
      tokens.push({ kind: 'word', text, upper: text.toUpperCase(), start, end: i, line: startLine })
      continue
    }

    // Multi-char operators or single punctuation
    const start = i
    const startLine = line
    const two = sql.slice(i, i + 2)
    if (two === '<>' || two === '!=' || two === '<=' || two === '>=' || two === '||' || two === '::' || two === '->>' || two === '->') {
      i += two === '->>' ? 3 : 2
    } else {
      i++
    }
    const text = sql.slice(start, i)
    tokens.push({ kind: 'punct', text, upper: text, start, end: i, line: startLine })
  }

  return tokens
}

function stripIdentQuotes(s: string): string {
  if (s.length >= 2) {
    if ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === '`' && s[s.length - 1] === '`')) {
      return s.slice(1, -1)
    }
  }
  return s
}

const TABLE_STOP_KEYWORDS = new Set([
  'SET',
  'WHERE',
  'VALUES',
  'SELECT',
  'JOIN',
  'LEFT',
  'RIGHT',
  'INNER',
  'OUTER',
  'FULL',
  'CROSS',
  'ON',
  'USING',
  'GROUP',
  'ORDER',
  'HAVING',
  'LIMIT',
  'OFFSET',
  'RETURNING',
  'AS',
  'IF',
  'NOT',
  'EXISTS',
  'ONLY',
  'ADD',
  'DROP',
  'ALTER',
  'RENAME',
  'COLUMN',
  'TABLE',
  'COMMIT',
  'ROLLBACK',
  'TEMP',
  'TEMPORARY',
  'LOCAL',
  'SESSION',
  'TRANSACTION',
  'CASCADE',
  'RESTRICT',
  'CONCURRENTLY',
  'INDEX',
  'VIEW',
  'SCHEMA',
  'MATERIALIZED',
  'UNLOGGED',
])

function classifyStatementTokens(
  codeTokens: RawToken[],
  rawSlice: string,
  index: number,
  startLine: number,
  endLine: number,
  startOffset: number,
  endOffset: number,
): AnalyzedStatement {
  // Determine top-level statement keyword (skipping leading parens)
  let primary = ''
  let depth = 0
  const topWords: string[] = []
  let hasTopLevelWhere = false
  let hasAlterDrop = false

  for (let idx = 0; idx < codeTokens.length; idx++) {
    const t = codeTokens[idx]
    if (t.kind === 'punct') {
      if (t.text === '(') depth++
      else if (t.text === ')' && depth > 0) depth--
      continue
    }
    if (depth === 0 && t.kind === 'word') {
      topWords.push(t.upper)
      if (!primary) {
        primary = t.upper
      }
      if (t.upper === 'WHERE') {
        hasTopLevelWhere = true
      }
      if (primary === 'ALTER' && t.upper === 'DROP') {
        hasAlterDrop = true
      }
    }
  }

  // Handle WITH ... SELECT / INSERT / UPDATE / DELETE
  let effectiveType = primary || 'SQL'
  if (primary === 'WITH') {
    for (let k = 1; k < topWords.length; k++) {
      const w = topWords[k]
      if (w === 'SELECT' || w === 'INSERT' || w === 'UPDATE' || w === 'DELETE' || w === 'MERGE') {
        effectiveType = w
        break
      }
    }
  } else if (primary === 'START' && topWords[1] === 'TRANSACTION') {
    effectiveType = 'BEGIN'
  } else if (primary === 'CREATE' && topWords[1] === 'OR' && topWords[2] === 'REPLACE') {
    effectiveType = 'CREATE'
  }

  const warnings: StatementWarning[] = []
  let category: StatementCategory = 'other'

  switch (effectiveType) {
    case 'DROP':
    case 'TRUNCATE':
      category = 'destructive'
      warnings.push('destructive')
      break
    case 'ALTER':
      if (hasAlterDrop) {
        category = 'destructive'
        warnings.push('destructive')
      } else {
        category = 'ddl'
      }
      break
    case 'CREATE':
    case 'RENAME':
    case 'COMMENT':
      category = 'ddl'
      break
    case 'DELETE':
    case 'UPDATE':
      if (!hasTopLevelWhere) {
        category = 'destructive'
        warnings.push('no_where')
      } else {
        category = 'write'
      }
      break
    case 'INSERT':
    case 'MERGE':
    case 'REPLACE':
    case 'UPSERT':
    case 'COPY':
    case 'CALL':
    case 'DO':
      category = 'write'
      break
    case 'GRANT':
    case 'REVOKE':
    case 'SET':
    case 'PRAGMA':
    case 'VACUUM':
    case 'ANALYZE':
    case 'LOCK':
    case 'REINDEX':
      category = 'admin'
      break
    case 'BEGIN':
    case 'COMMIT':
    case 'END':
    case 'ROLLBACK':
    case 'SAVEPOINT':
    case 'RELEASE':
      category = 'txn'
      break
    case 'SELECT':
    case 'WITH':
    case 'SHOW':
    case 'EXPLAIN':
    case 'DESCRIBE':
    case 'DESC':
      category = 'read'
      break
    default:
      category = 'other'
  }

  // Extract up to 4 referenced table names
  const tables: string[] = []
  const seenTables = new Set<string>()
  const addTable = (name: string) => {
    const clean = name.trim()
    if (!clean || seenTables.has(clean.toLowerCase())) return
    seenTables.add(clean.toLowerCase())
    if (tables.length < 4) tables.push(clean)
  }

  const isCreateIndex = primary === 'CREATE' && topWords.includes('INDEX')
  for (let idx = 0; idx < codeTokens.length; idx++) {
    const t = codeTokens[idx]
    if (t.kind !== 'word') continue
    const u = t.upper
    if (
      u === 'FROM' ||
      u === 'INTO' ||
      u === 'UPDATE' ||
      u === 'TABLE' ||
      u === 'TRUNCATE' ||
      u === 'JOIN' ||
      (isCreateIndex && u === 'ON')
    ) {
      let j = idx + 1
      // Skip optional IF [NOT] EXISTS / ONLY / TABLE
      while (j < codeTokens.length && codeTokens[j].kind === 'word') {
        const nu = codeTokens[j].upper
        if (nu === 'IF' || nu === 'NOT' || nu === 'EXISTS' || nu === 'ONLY' || nu === 'TABLE') {
          j++
        } else {
          break
        }
      }
      if (j < codeTokens.length) {
        const next = codeTokens[j]
        if (
          (next.kind === 'word' && !TABLE_STOP_KEYWORDS.has(next.upper)) ||
          next.kind === 'ident'
        ) {
          let tbl = stripIdentQuotes(next.text)
          // Support schema.table
          if (
            j + 2 < codeTokens.length &&
            codeTokens[j + 1].kind === 'punct' &&
            codeTokens[j + 1].text === '.' &&
            (codeTokens[j + 2].kind === 'word' || codeTokens[j + 2].kind === 'ident')
          ) {
            tbl = `${tbl}.${stripIdentQuotes(codeTokens[j + 2].text)}`
          }
          addTable(tbl)
        }
      }
    }
  }

  // Concise single-line preview from code tokens
  const collapsed = rawSlice.replace(/\s+/g, ' ').trim()
  const preview = collapsed.length > 84 ? `${collapsed.slice(0, 81)}...` : collapsed

  return {
    index,
    type: effectiveType,
    category,
    tables,
    warnings,
    preview,
    startLine,
    endLine,
    lineCount: Math.max(1, endLine - startLine + 1),
    startOffset,
    endOffset,
  }
}

export function analyzeQuery(queryText: string, engine: string): QueryAnalysis {
  const family = detectQueryFamily(engine)
  const lines = queryText.split('\n')
  const lineCount = lines.length
  const byteSize = new TextEncoder().encode(queryText).length
  const isSingleLongLine = lineCount <= 2 && queryText.trim().length > 160

  const counts = {
    destructive: 0,
    ddl: 0,
    write: 0,
    read: 0,
    admin: 0,
    txn: 0,
    other: 0,
    noWhere: 0,
  }

  if (family !== 'sql' || !queryText.trim()) {
    return {
      family,
      lineCount,
      byteSize,
      isSingleLongLine,
      statements: [],
      counts,
    }
  }

  const tokens = scanSQLTokens(queryText, engineUsesBackslashEscapes(engine))
  const statements: AnalyzedStatement[] = []
  let stmtTokens: RawToken[] = []
  let stmtStartOffset = -1
  let stmtStartLine = 1

  const flushStmt = (endOffset: number, endLine: number) => {
    const meaningful = stmtTokens.filter((t) => t.kind !== 'ws' && t.kind !== 'comment')
    if (meaningful.length > 0 && stmtStartOffset >= 0) {
      const firstMeaningful = meaningful[0]
      const lastMeaningful = meaningful[meaningful.length - 1]
      const slice = queryText.slice(firstMeaningful.start, lastMeaningful.end)
      const stmt = classifyStatementTokens(
        meaningful,
        slice,
        statements.length + 1,
        firstMeaningful.line,
        endLine,
        firstMeaningful.start,
        Math.max(endOffset, lastMeaningful.end),
      )
      statements.push(stmt)
      counts[stmt.category]++
      if (stmt.warnings.includes('no_where')) counts.noWhere++
    }
    stmtTokens = []
    stmtStartOffset = -1
  }

  for (const tok of tokens) {
    if (tok.kind === 'punct' && tok.text === ';') {
      flushStmt(tok.end, tok.line)
      continue
    }
    if (stmtStartOffset < 0 && tok.kind !== 'ws' && tok.kind !== 'comment') {
      stmtStartOffset = tok.start
      stmtStartLine = tok.line
    }
    stmtTokens.push(tok)
  }
  const lastLine = Math.max(stmtStartLine, lineCount)
  flushStmt(queryText.length, lastLine)

  return {
    family,
    lineCount,
    byteSize,
    isSingleLongLine,
    statements,
    counts,
  }
}

const TOP_LEVEL_CLAUSE_SINGLE = new Set([
  'SELECT',
  'FROM',
  'WHERE',
  'HAVING',
  'LIMIT',
  'OFFSET',
  'RETURNING',
  'VALUES',
  'SET',
  'USING',
  'UNION',
  'INTERSECT',
  'EXCEPT',
  'WITH',
  'UPDATE',
])

const TWO_WORD_CLAUSES = new Set([
  'GROUP BY',
  'ORDER BY',
  'INSERT INTO',
  'DELETE FROM',
  'ALTER TABLE',
  'CREATE TABLE',
  'CREATE INDEX',
  'DROP TABLE',
  'DROP INDEX',
  'ON CONFLICT',
  'UNION ALL',
  'LEFT JOIN',
  'RIGHT JOIN',
  'INNER JOIN',
  'FULL JOIN',
  'CROSS JOIN',
  'ADD COLUMN',
  'DROP COLUMN',
  'ALTER COLUMN',
])

export function formatQuery(queryText: string, engine: string): { text: string; changed: boolean } {
  const family = detectQueryFamily(engine)
  if (!queryText.trim()) return { text: queryText, changed: false }

  if (family === 'document') {
    const trimmed = queryText.trim()
    // Handle pure JSON
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const pretty = JSON.stringify(JSON.parse(trimmed), null, 2)
        return { text: pretty, changed: pretty !== queryText }
      } catch {
        return { text: queryText, changed: false }
      }
    }
    // Handle Elasticsearch HTTP-line + JSON body
    const nl = trimmed.indexOf('\n')
    if (nl > 0) {
      const head = trimmed.slice(0, nl).trimEnd()
      const body = trimmed.slice(nl + 1).trim()
      if (body.startsWith('{') || body.startsWith('[')) {
        try {
          const pretty = `${head}\n${JSON.stringify(JSON.parse(body), null, 2)}`
          return { text: pretty, changed: pretty !== queryText }
        } catch {
          return { text: queryText, changed: false }
        }
      }
    }
    return { text: queryText, changed: false }
  }

  if (family !== 'sql') {
    return { text: queryText, changed: false }
  }

  // Skip formatting for massive SQL dumps > 400KB to keep formatting instant
  if (queryText.length > 400_000) {
    return { text: queryText, changed: false }
  }

  const allTokens = scanSQLTokens(queryText, engineUsesBackslashEscapes(engine))
  const tokens = allTokens.filter((t) => t.kind !== 'ws')
  if (tokens.length === 0) return { text: queryText, changed: false }

  const out: string[] = []
  let depth = 0
  let inWhere = false
  let inValues = false
  let lineStart = true
  let prevTok: RawToken | null = null

  const pushNewline = (indentLevel: number) => {
    // Trim trailing spaces on current line
    while (out.length > 0 && out[out.length - 1] === ' ') out.pop()
    out.push('\n')
    if (indentLevel > 0) out.push('  '.repeat(indentLevel))
    lineStart = true
  }

  const needsSpaceBefore = (prev: RawToken | null, cur: RawToken): boolean => {
    if (!prev || lineStart) return false
    if (prev.kind === 'punct' && (prev.text === '(' || prev.text === '.' || prev.text === '::')) return false
    if (cur.kind === 'punct') {
      if (cur.text === ',' || cur.text === ';' || cur.text === ')' || cur.text === '.' || cur.text === '::') {
        return false
      }
      if (cur.text === '(') {
        // Function call foo(...) keeps no space; keyword/clause before (...) keeps space
        if (prev.kind === 'word' && !SQL_KEYWORDS.has(prev.upper)) return false
      }
    }
    return true
  }

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]
    const next = i + 1 < tokens.length ? tokens[i + 1] : null

    if (tok.kind === 'comment') {
      if (!lineStart) out.push(' ')
      out.push(tok.text)
      pushNewline(depth > 0 ? 1 : 0)
      prevTok = tok
      continue
    }

    if (tok.kind === 'punct' && tok.text === ';') {
      while (out.length > 0 && out[out.length - 1] === ' ') out.pop()
      out.push(';')
      inWhere = false
      inValues = false
      depth = 0
      if (next) {
        out.push('\n\n')
        lineStart = true
      }
      prevTok = tok
      continue
    }

    // Two-word clause check at top level
    if (depth === 0 && tok.kind === 'word' && next && next.kind === 'word') {
      const pair = `${tok.upper} ${next.upper}`
      if (TWO_WORD_CLAUSES.has(pair)) {
        if (!lineStart) pushNewline(0)
        out.push(tok.text, ' ', next.text)
        lineStart = false
        inWhere = false
        inValues = false
        prevTok = next
        i++
        continue
      }
    }

    if (depth === 0 && tok.kind === 'word') {
      if (TOP_LEVEL_CLAUSE_SINGLE.has(tok.upper)) {
        if (!lineStart) pushNewline(0)
        out.push(tok.text)
        lineStart = false
        inWhere = tok.upper === 'WHERE'
        inValues = tok.upper === 'VALUES'
        prevTok = tok
        continue
      }
      if ((tok.upper === 'AND' || tok.upper === 'OR') && inWhere) {
        pushNewline(1)
        out.push(tok.text)
        lineStart = false
        prevTok = tok
        continue
      }
      if (tok.upper === 'JOIN' && prevTok?.upper !== 'LEFT' && prevTok?.upper !== 'RIGHT' && prevTok?.upper !== 'INNER' && prevTok?.upper !== 'FULL' && prevTok?.upper !== 'CROSS') {
        if (!lineStart) pushNewline(0)
        out.push(tok.text)
        lineStart = false
        inWhere = false
        prevTok = tok
        continue
      }
    }

    if (tok.kind === 'punct' && tok.text === '(') {
      if (needsSpaceBefore(prevTok, tok)) out.push(' ')
      out.push('(')
      depth++
      lineStart = false
      prevTok = tok
      continue
    }

    if (tok.kind === 'punct' && tok.text === ')') {
      if (depth > 0) depth--
      out.push(')')
      lineStart = false
      prevTok = tok
      continue
    }

    if (tok.kind === 'punct' && tok.text === ',' && depth === 0 && inValues) {
      out.push(',')
      pushNewline(1)
      prevTok = tok
      continue
    }

    if (needsSpaceBefore(prevTok, tok)) {
      out.push(' ')
    }
    out.push(tok.text)
    lineStart = false
    prevTok = tok
  }

  const formatted = out.join('').trim()
  return { text: formatted, changed: formatted !== queryText.trim() }
}

const SQL_KEYWORDS = new Set([
  'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'IN', 'IS', 'NULL', 'AS', 'ON', 'USING',
  'JOIN', 'LEFT', 'RIGHT', 'INNER', 'OUTER', 'FULL', 'CROSS', 'NATURAL',
  'GROUP', 'BY', 'HAVING', 'ORDER', 'ASC', 'DESC', 'NULLS', 'FIRST', 'LAST',
  'LIMIT', 'OFFSET', 'FETCH', 'NEXT', 'ROWS', 'ONLY', 'RETURNING',
  'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'MERGE', 'REPLACE', 'UPSERT',
  'ON', 'CONFLICT', 'DO', 'NOTHING', 'EXCLUDED',
  'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'RENAME', 'COMMENT', 'TABLE', 'INDEX', 'UNIQUE',
  'VIEW', 'MATERIALIZED', 'SEQUENCE', 'SCHEMA', 'DATABASE', 'EXTENSION', 'FUNCTION', 'TRIGGER',
  'ADD', 'COLUMN', 'CONSTRAINT', 'PRIMARY', 'KEY', 'FOREIGN', 'REFERENCES', 'CHECK', 'DEFAULT',
  'IF', 'EXISTS', 'CASCADE', 'RESTRICT', 'CONCURRENTLY',
  'WITH', 'RECURSIVE', 'UNION', 'ALL', 'INTERSECT', 'EXCEPT', 'DISTINCT',
  'CASE', 'WHEN', 'THEN', 'ELSE', 'END', 'CAST', 'BETWEEN', 'LIKE', 'ILIKE', 'SIMILAR', 'TO',
  'BEGIN', 'START', 'TRANSACTION', 'COMMIT', 'ROLLBACK', 'SAVEPOINT', 'RELEASE',
  'GRANT', 'REVOKE', 'EXPLAIN', 'ANALYZE', 'PRAGMA', 'SHOW', 'DESCRIBE', 'VACUUM', 'LOCK', 'COPY',
  'TRUE', 'FALSE', 'UNKNOWN', 'FOR', 'SHARE', 'NOWAIT', 'SKIP', 'LOCKED',
])

const REDIS_KEYWORDS = new Set([
  'GET', 'SET', 'DEL', 'UNLINK', 'EXISTS', 'EXPIRE', 'TTL', 'PTTL', 'KEYS', 'SCAN',
  'HGET', 'HSET', 'HDEL', 'HGETALL', 'HSCAN', 'LPUSH', 'RPUSH', 'LPOP', 'RPOP', 'LRANGE',
  'SADD', 'SREM', 'SMEMBERS', 'SSCAN', 'ZADD', 'ZREM', 'ZRANGE', 'ZSCAN',
  'FLUSHDB', 'FLUSHALL', 'CONFIG', 'CLIENT', 'INFO', 'EVAL', 'EVALSHA', 'SCRIPT', 'MULTI', 'EXEC',
  'PUBLISH', 'SUBSCRIBE', 'MGET', 'MSET', 'INCR', 'DECR', 'RENAME', 'COPY', 'MIGRATE',
])

export function computeLineStates(lines: string[], family: QueryFamily): LexLineState[] {
  const states: LexLineState[] = new Array(lines.length)
  let blockDepth = 0
  let inSingle = false
  let dollarTag = ''

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    states[lineIdx] = { blockDepth, inSingle, dollarTag }
    if (family !== 'sql') continue

    const line = lines[lineIdx]
    const n = line.length
    let i = 0
    while (i < n) {
      if (blockDepth > 0) {
        if (line[i] === '/' && i + 1 < n && line[i + 1] === '*') {
          blockDepth++
          i += 2
          continue
        }
        if (line[i] === '*' && i + 1 < n && line[i + 1] === '/') {
          blockDepth--
          i += 2
          continue
        }
        i++
        continue
      }
      if (dollarTag) {
        if (line.startsWith(dollarTag, i)) {
          i += dollarTag.length
          dollarTag = ''
          continue
        }
        i++
        continue
      }
      if (inSingle) {
        if (line[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (line[i] === "'") {
          if (i + 1 < n && line[i + 1] === "'") {
            i += 2
            continue
          }
          inSingle = false
        }
        i++
        continue
      }
      if ((line[i] === '-' && i + 1 < n && line[i + 1] === '-') || line[i] === '#') {
        break
      }
      if (line[i] === '/' && i + 1 < n && line[i + 1] === '*') {
        blockDepth = 1
        i += 2
        continue
      }
      if (line[i] === "'") {
        inSingle = true
        i++
        continue
      }
      if (line[i] === '"') {
        i++
        while (i < n) {
          if (line[i] === '"') {
            if (i + 1 < n && line[i + 1] === '"') {
              i += 2
              continue
            }
            i++
            break
          }
          i++
        }
        continue
      }
      if (line[i] === '$') {
        const tag = parseDollarTagAt(line, i)
        if (tag) {
          dollarTag = tag
          i += tag.length
          continue
        }
      }
      i++
    }
  }

  return states
}

export function tokenizeCodeLine(
  line: string,
  family: QueryFamily,
  startState?: LexLineState,
): CodeToken[] {
  if (!line) return []
  // Protect main thread against massive unformatted single-line payloads
  if (line.length > 4000) {
    return [{ kind: 'plain', text: line }]
  }

  if (family === 'document') {
    return tokenizeDocumentLine(line)
  }
  if (family === 'kv') {
    return tokenizeKVLine(line)
  }

  const tokens: CodeToken[] = []
  const n = line.length
  let i = 0
  let blockDepth = startState?.blockDepth ?? 0
  let inSingle = startState?.inSingle ?? false
  let dollarTag = startState?.dollarTag ?? ''

  const push = (kind: CodeTokenKind, text: string) => {
    if (!text) return
    const last = tokens[tokens.length - 1]
    if (last && last.kind === kind) {
      last.text += text
    } else {
      tokens.push({ kind, text })
    }
  }

  while (i < n) {
    if (blockDepth > 0) {
      const start = i
      while (i < n && blockDepth > 0) {
        if (line[i] === '/' && i + 1 < n && line[i + 1] === '*') {
          blockDepth++
          i += 2
          continue
        }
        if (line[i] === '*' && i + 1 < n && line[i + 1] === '/') {
          blockDepth--
          i += 2
          continue
        }
        i++
      }
      push('comment', line.slice(start, i))
      continue
    }

    if (dollarTag) {
      const closeIdx = line.indexOf(dollarTag, i)
      if (closeIdx >= 0) {
        push('string', line.slice(i, closeIdx + dollarTag.length))
        i = closeIdx + dollarTag.length
        dollarTag = ''
      } else {
        push('string', line.slice(i))
        i = n
      }
      continue
    }

    if (inSingle) {
      const start = i
      while (i < n) {
        if (line[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (line[i] === "'") {
          if (i + 1 < n && line[i + 1] === "'") {
            i += 2
            continue
          }
          i++
          inSingle = false
          break
        }
        i++
      }
      push('string', line.slice(start, i))
      continue
    }

    const ch = line[i]
    if ((ch === '-' && i + 1 < n && line[i + 1] === '-') || ch === '#') {
      push('comment', line.slice(i))
      break
    }

    if (ch === '/' && i + 1 < n && line[i + 1] === '*') {
      blockDepth = 1
      const start = i
      i += 2
      while (i < n && blockDepth > 0) {
        if (line[i] === '/' && i + 1 < n && line[i + 1] === '*') {
          blockDepth++
          i += 2
          continue
        }
        if (line[i] === '*' && i + 1 < n && line[i + 1] === '/') {
          blockDepth--
          i += 2
          continue
        }
        i++
      }
      push('comment', line.slice(start, i))
      continue
    }

    if (ch === "'") {
      const start = i
      i++
      inSingle = true
      while (i < n) {
        if (line[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (line[i] === "'") {
          if (i + 1 < n && line[i + 1] === "'") {
            i += 2
            continue
          }
          i++
          inSingle = false
          break
        }
        i++
      }
      push('string', line.slice(start, i))
      continue
    }

    if (ch === '"' || ch === '`') {
      const quote = ch
      const start = i
      i++
      while (i < n) {
        if (line[i] === quote) {
          if (i + 1 < n && line[i + 1] === quote) {
            i += 2
            continue
          }
          i++
          break
        }
        i++
      }
      push('ident', line.slice(start, i))
      continue
    }

    if (ch === '$') {
      const tag = parseDollarTagAt(line, i)
      if (tag) {
        const start = i
        i += tag.length
        const closeIdx = line.indexOf(tag, i)
        if (closeIdx >= 0) {
          i = closeIdx + tag.length
        } else {
          dollarTag = tag
          i = n
        }
        push('string', line.slice(start, i))
        continue
      }
    }

    if (/[0-9]/.test(ch)) {
      const start = i
      while (i < n && /[0-9A-Za-z_.]/.test(line[i])) i++
      push('number', line.slice(start, i))
      continue
    }

    if (/[A-Za-z_]/.test(ch)) {
      const start = i
      while (i < n && isIdentChar(line[i])) i++
      const word = line.slice(start, i)
      const upper = word.toUpperCase()
      if (SQL_KEYWORDS.has(upper)) {
        push('keyword', word)
      } else {
        // Check if followed by '(' (ignoring spaces)
        let look = i
        while (look < n && line[look] === ' ') look++
        push(look < n && line[look] === '(' ? 'fn' : 'plain', word)
      }
      continue
    }

    if (ch === ' ' || ch === '\t') {
      const start = i
      while (i < n && (line[i] === ' ' || line[i] === '\t')) i++
      push('plain', line.slice(start, i))
      continue
    }

    push('operator', ch)
    i++
  }

  return tokens
}

function tokenizeDocumentLine(line: string): CodeToken[] {
  const tokens: CodeToken[] = []
  const n = line.length
  let i = 0
  while (i < n) {
    const ch = line[i]
    if (ch === '"') {
      const start = i
      i++
      while (i < n) {
        if (line[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (line[i] === '"') {
          i++
          break
        }
        i++
      }
      let look = i
      while (look < n && line[look] === ' ') look++
      const isKey = look < n && line[look] === ':'
      tokens.push({ kind: isKey ? 'ident' : 'string', text: line.slice(start, i) })
      continue
    }
    if (/[0-9-]/.test(ch) && /^-?[0-9]/.test(line.slice(i))) {
      const m = line.slice(i).match(/^-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/)
      if (m) {
        tokens.push({ kind: 'number', text: m[0] })
        i += m[0].length
        continue
      }
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i
      while (i < n && /[A-Za-z0-9_/-]/.test(line[i])) i++
      const word = line.slice(start, i)
      const lower = word.toLowerCase()
      if (
        lower === 'true' ||
        lower === 'false' ||
        lower === 'null' ||
        word === 'GET' ||
        word === 'POST' ||
        word === 'PUT' ||
        word === 'DELETE' ||
        word === 'HEAD'
      ) {
        tokens.push({ kind: 'keyword', text: word })
      } else {
        tokens.push({ kind: 'plain', text: word })
      }
      continue
    }
    tokens.push({ kind: 'plain', text: ch })
    i++
  }
  return tokens
}

function tokenizeKVLine(line: string): CodeToken[] {
  const tokens: CodeToken[] = []
  const n = line.length
  let i = 0
  let firstWordSeen = false
  while (i < n) {
    const ch = line[i]
    if (ch === '"' || ch === "'") {
      const q = ch
      const start = i
      i++
      while (i < n) {
        if (line[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (line[i] === q) {
          i++
          break
        }
        i++
      }
      tokens.push({ kind: 'string', text: line.slice(start, i) })
      continue
    }
    if (/[0-9]/.test(ch)) {
      const start = i
      while (i < n && /[0-9.]/.test(line[i])) i++
      tokens.push({ kind: 'number', text: line.slice(start, i) })
      continue
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i
      while (i < n && /[A-Za-z0-9_:-]/.test(line[i])) i++
      const word = line.slice(start, i)
      if (!firstWordSeen || REDIS_KEYWORDS.has(word.toUpperCase())) {
        firstWordSeen = true
        tokens.push({ kind: 'keyword', text: word })
      } else {
        tokens.push({ kind: 'plain', text: word })
      }
      continue
    }
    tokens.push({ kind: 'plain', text: ch })
    i++
  }
  return tokens
}
