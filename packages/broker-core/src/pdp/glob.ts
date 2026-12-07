/**
 * Safe, non-backtracking glob matcher (`*`, `?`, and `|` alternation) with zero
 * RegExp compilation. Prevents ReDoS across Cloudflare Workers, Node sidecars,
 * and CLI routers.
 */
function globMatchSingle(
  pattern: string,
  value: string,
  caseInsensitive: boolean,
): boolean {
  const pat = caseInsensitive ? pattern.toLowerCase() : pattern;
  const str = caseInsensitive ? value.toLowerCase() : value;

  let pIdx = 0;
  let sIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < str.length) {
    const pChar = pat[pIdx];
    if (pIdx < pat.length && (pChar === "?" || pChar === str[sIdx])) {
      pIdx += 1;
      sIdx += 1;
    } else if (pIdx < pat.length && pChar === "*") {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx += 1;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      sIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pat.length && pat[pIdx] === "*") {
    pIdx += 1;
  }

  return pIdx === pat.length;
}

export function globMatch(
  pattern: string,
  value: string,
  caseInsensitive = true,
): boolean {
  if (pattern.includes("|")) {
    const alternatives = pattern
      .split("|")
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
    if (alternatives.length === 0) {
      return false;
    }
    return alternatives.some((alt) => globMatchSingle(alt, value, caseInsensitive));
  }

  return globMatchSingle(pattern, value, caseInsensitive);
}
