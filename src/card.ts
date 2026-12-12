// Card number: 14–19 digits (a single space or hyphen may sit between them), passes the Luhn check digit, and the start and length match a card network that still issues cards today.
// A regex plus the Luhn check. The check digit alone lets about one in ten long digit strings pass by chance, so several more checks are added:
//   - the start and length must match a card network (12- and 13-digit are never accepted; 14 digits only Diners Club, 15 digits only American Express)
//   - strings starting with year-month-day-hour-minute-second are timestamps, not card numbers
//   - strings stuck to other letters or digits with a hyphen or underscore (job-…, …-code, task_…) are identifiers, not card numbers
//   - decimals and phone numbers with a country code are not card numbers; with separators, the grouping must look like what is printed on a card
// Public test card numbers from each network are let through.

export type CardHit = { start: number; end: number; digits: string }

// a run of digit groups: groups separated by one space or hyphen
const RUN_RE = /(?<![\dA-Za-z_])\d+(?:[ -]\d+)*(?![\dA-Za-z_])/g

// long digit string starting with year-month-day-hour-minute-second (20261129061823347)
const STAMP = /^20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[01]\d|2[0-3])[0-5]\d[0-5]\d/

export function luhn(digits: string): boolean {
  let sum = 0
  for (let i = 0; i < digits.length; i += 1) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48
    if (i % 2 === 1) {
      d *= 2
      if (d > 9) d -= 9
    }
    sum += d
  }
  return sum % 10 === 0
}

const between = (digits: string, len: number, lo: number, hi: number): boolean => {
  const n = Number(digits.slice(0, len))
  return n >= lo && n <= hi
}

// Return the network whose start and length match, or undefined if none does.
// Only lengths still issued today are accepted: 13-digit Visa and 12–15-digit Maestro were discontinued long ago, and keeping them would only make 12–15-digit identifiers (such as upstream card IDs) look like card numbers.
export function brand(d: string): string | undefined {
  const n = d.length
  if (d.startsWith('4') && (n === 16 || n === 19)) return 'visa'
  if (n === 16 && (between(d, 2, 51, 55) || between(d, 4, 2221, 2720))) return 'mastercard'
  if (n === 15 && (d.startsWith('34') || d.startsWith('37'))) return 'amex'
  if (n >= 16 && n <= 19 && (d.startsWith('6011') || d.startsWith('65') || between(d, 3, 644, 649))) return 'discover'
  if (n >= 16 && n <= 19 && d.startsWith('62')) return 'unionpay'
  if (n >= 16 && n <= 19 && between(d, 4, 3528, 3589)) return 'jcb'
  if (n === 14 && (d.startsWith('36') || between(d, 3, 300, 305))) return 'diners'
  if (n >= 16 && n <= 19 && (d.startsWith('36') || d.startsWith('38') || d.startsWith('39') || between(d, 3, 300, 305) || d.startsWith('3095'))) return 'diners'
  if (n >= 16 && n <= 19 && between(d, 4, 2200, 2204)) return 'mir'
  if (n >= 16 && n <= 19 && (d.startsWith('50') || between(d, 2, 56, 69))) return 'maestro'
  return undefined
}

// Public test card numbers from card networks and payment providers (those in the Stripe, PayPal, Adyen and Braintree docs); not real cards
const TEST_CARDS = new Set([
  '4111111111111111', '4242424242424242', '4012888888881881', '4000056655665556', '4000000000000002', '4000000000009995',
  '4000002500003155', '4000000000003220', '4222222222222', '4917610000000000', '4444333322221111', '4012000033330026',
  '5555555555554444', '5105105105105100', '5200828282828210', '2223003122003222', '2223000048400011', '5454545454545454',
  '378282246310005', '371449635398431', '378734493671000', '6011111111111117', '6011000990139424', '6011981111111113',
  '3056930009020004', '36227206271667', '30569309025904', '38520000023237', '3530111333300000', '3566002020360505',
  '6200000000000005', '6200000000000047', '6205500000000000004', '6759649826438453', '6304000000000000', '5019717010103742',
])

// With separators, the grouping must look like what is printed on a card: every group before the last has 4 digits, the last has 1–4 (16 digits as 4-4-4-4, 19 digits as 4-4-4-4-3, 13 digits as 4-4-4-1),
// or American Express 4-6-5, Diners Club 4-6-4, UnionPay 6-13. Line number lists, timestamps and file sizes, which are digits separated by spaces, cannot form these groupings.
function cardLike(lens: number[]): boolean {
  if (lens.length === 1) return true
  const s = lens.join('-')
  if (s === '4-6-5' || s === '4-6-4' || s === '6-13') return true
  return lens.length >= 3 && lens.slice(0, -1).every(n => n === 4) && lens[lens.length - 1]! >= 1 && lens[lens.length - 1]! <= 4
}

export function scanCards(text: string): CardHit[] {
  const hits: CardHit[] = []
  RUN_RE.lastIndex = 0
  for (;;) {
    const m = RUN_RE.exec(text)
    if (m === null) break
    // split into groups of digits, noting each group's position and the separator in front of it
    const groups: { start: number; end: number; sep: string }[] = []
    const re = /\d+/g
    for (;;) {
      const g = re.exec(m[0])
      if (g === null) break
      groups.push({ start: m.index + g.index, end: m.index + g.index + g[0].length, sep: g.index === 0 ? '' : m[0][g.index - 1]! })
    }
    let i = 0
    while (i < groups.length) {
      let found = -1
      // starting from group i, combine groups forward; as soon as a card number can be formed, it counts; try the longer ones first
      for (let j = groups.length - 1; j >= i; j -= 1) {
        const span = groups.slice(i, j + 1)
        const digits = span.map(g => text.slice(g.start, g.end)).join('')
        if (digits.length < 14 || digits.length > 19) continue
        if (span.slice(1).some(g => g.sep !== span[1]!.sep) || !cardLike(span.map(g => g.end - g.start))) continue
        const from = span[0]!.start
        const to = span[span.length - 1]!.end
        // decimals (6.4539…, 27.527996300) and phone numbers with a country code (+62…) are not card numbers
        if (i === 0 && (text[from - 1] === '+' || (text[from - 1] === '.' && /\d/.test(text[from - 2] ?? '')))) continue
        if (j === groups.length - 1 && text[to] === '.' && /\d/.test(text[to + 1] ?? '')) continue
        if (span.length === 1) {
          // an unseparated run: one stuck to other letters or digits with a hyphen is an identifier (card-…, …-code, 2026-…), and a timestamp is not a card number either
          const next = groups[j + 1]
          if ((i > 0 && span[0]!.sep === '-') || (next !== undefined && next.sep === '-')) continue
          if (text[from - 1] === '-' && /[A-Za-z0-9]/.test(text[from - 2] ?? '')) continue
          if (text[to] === '-' && /[A-Za-z]/.test(text[to + 1] ?? '')) continue
          if (STAMP.test(digits)) continue
        }
        if (/^(\d)\1+$/.test(digits)) continue
        if (!luhn(digits) || brand(digits) === undefined || TEST_CARDS.has(digits)) continue
        hits.push({ start: from, end: to, digits })
        found = j
        break
      }
      i = found >= 0 ? found + 1 : i + 1
    }
  }
  return hits
}
