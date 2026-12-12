// Client-only supplement for v2 matches. Each row requires BOTH a user intent and
// an independent technical anchor. The last two lists are evidence required in the same item.
// Static vocabulary only: never send prompts or store tags, labels or query terms on disk.
const TOPICS = [
  // Recovery plans and database backups
  [/\b(?:backup|datensicherung|sicherung|pgdump)\b/, /\b(?:database|postgres|supabase|pitr|restore\w*|wiederherstell\p{L}*|recovery)\b/u, ["backup"], ["pitr", "recovery"]],
  // Emergency controls
  [/\bemergency\b/, /\b(?:stop|shutdown|switch|abschalt\p{L}*|notfall\p{L}*|ernstfall)\b/u, ["emergency"], ["stop", "switch"]],
  // Mail authentication
  [/\b(?:mail|email|domain|dns)\b/, /\b(?:spf|dkim|dmarc)\b/, ["spf"], ["dmarc"]],
  // DNS chain of trust
  [/\bdnssec\b/, /\b(?:dns|registrar|ionos|cloudflare|domain)\b/, ["dnssec"], ["dns", "ionos"]],
  // Database grants
  [/\b(?:permission|execute|leserolle|readonly|leserecht\p{L}*)\b/u, /\b(?:postgres\w*|sql|database|rpc|anon)\b/, ["permission"], ["sql", "anon"]],
  // Database lint
  [/\b(?:advisor|lint\w*)\b/, /\b(?:supabase|rls|definer|view)\b/, ["advisor"], ["definer", "functions"]],
  // Token verification
  [/\b(?:jwt|signing|signatur\p{L}*)\b/u, /\b(?:legacy|asymmetr\p{L}*|anon|supabase)\b/u, ["legacy"], ["anon", "jwt"]],
  // CI credentials
  [/\b(?:deployment|deploy\w*|actions|pipeline\w*)\b/, /\b(?:github|gitlab)\b/, ["github", "gitlab"], ["token", "secret", "branch"]],
  // Admin authentication
  [/\b(?:mfa|2fa|mehrfaktor\p{L}*)\b/u, /\b(?:admin\p{L}*|privileg\p{L}*)\b/u, ["mfa", "2fa"], ["platform", "account", "permission"], true],
  // Audit retention
  [/\b(?:logs?|protokoll\p{L}*|audit)\b/u, /\b(?:retention|aufbewahr\p{L}*|wochen|weeks|days|tage\p{L}*)\b/u, ["audit"], ["retention"]],
  // Canary controls
  [/\b(?:canary|honeypot|köder\p{L}*)\b/u, /\b(?:exfiltration|abfluss\p{L}*|alarm\p{L}*|datenabfluss)\b/u, ["canary", "honeypot"], ["exfiltration", "alert"]],
  // Application credentials
  [/\b(?:secret|key|schlüssel\p{L}*|token)\b/u, /\b(?:openai|anthropic|azure|aws)\b/, ["openai", "anthropic", "azure", "aws"], ["key", "secret", "token"]],
  // Third-party application access
  [/\b(?:oauth|consent|einwilligung\p{L}*|appzugriff)\b/u, /\b(?:entra|google|okta|workspace)\b/, ["oauth", "consent"], ["entra", "google", "okta", "workspace"]],
  // Hosted function lifecycle
  [/\b(?:deploy\w*|deployment|bereitstell\p{L}*|cli)\b/u, /\b(?:edge|functions|funktionen)\b/, ["edge"], ["deploy", "cli"]],
];

const PROVIDERS = new Set(["github", "gitlab", "openai", "anthropic", "azure", "aws", "entra", "google",
  "okta", "supabase", "workspace", "vercel", "cloudflare", "ionos", "microsoft"]);

// The eligibility filter and the fallback must see identical provider names. Preserve whole
// mixed-case brands such as GitHub, including when a following CamelCase word starts at a boundary.
export function topicWords(prompt, words) {
  const tokens = prompt.normalize("NFKC").split(/[^\p{L}\p{N}]+/u);
  const terms = new Set(words);
  for (const token of tokens) {
    if (!token) continue;
    const lower = token.toLowerCase();
    terms.add(lower);
    if (!/\p{Lu}/u.test(token)) continue;
    for (const provider of PROVIDERS) {
      if (lower.startsWith(provider) && /^\p{Lu}\p{Ll}/u.test(token.slice(provider.length))) terms.add(provider);
    }
  }
  return [...terms];
}

/** Refuse an explicit provider mismatch even when generic words would qualify.
 * A missing provider is not evidence that the item concerns a different provider. */
export function providerFilter(words, hash) {
  const named = words.filter((term) => PROVIDERS.has(term));
  if (!named.length) return () => true;
  const requested = new Set(named.map(hash));
  const known = new Set([...PROVIDERS].map(hash));
  return (entry) => {
    const terms = entry.extra ? [...entry.h, ...entry.extra] : entry.h;
    return terms.some((h) => requested.has(h)) || !terms.some((h) => known.has(h));
  };
}

/** At most one extra read. Refuse ambiguous candidates and unrelated named providers. */
export function topicMatch(entries, terms, hash) {
  const input = terms.join(" ");
  const selected = TOPICS.filter(([intent, anchor]) => intent.test(input) && anchor.test(input));
  if (!selected.length) return [];
  const matches = new Set();
  const providers = terms.filter((term) => PROVIDERS.has(term));
  // A named provider must agree with the item. Support words and reasons are never primary evidence.
  const allowed = (terms) => terms.filter((t) => !PROVIDERS.has(t) || providers.includes(t)).map(hash);
  for (const [, , first, second, identity] of selected) {
    const a = allowed(first), b = allowed(second);
    const bound = identity ? providers.map(hash) : [];
    for (const e of entries) {
      if (bound.length && !bound.some((h) => e.h.includes(h) || e.extra?.includes(h))) continue;
      if (a.some((h) => e.h.includes(h)) && b.some((h) => e.h.includes(h))) matches.add(e.id);
    }
  }
  return matches.size === 1 ? [...matches] : [];
}
