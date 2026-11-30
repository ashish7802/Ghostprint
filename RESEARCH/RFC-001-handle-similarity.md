# RFC-001: Cross-Platform Handle Similarity (Leetspeak, Homoglyph & Phonetic)

## 1. Mathematical Formulation
Threat actors migrating across markets/Telegram often mutate handles via leetspeak (`3->e`, `0->o`, `1->i`, `4->a`, `5->s`, `7->t`), Cyrillic/Greek homoglyphs (`а->a`, `о->o`, `р->p`, `с->c`, `е->e`), or numeric suffixes (`_2025`, `_v2`).
1. **Normalization:** Strip prefixes/suffixes (`_ops`, `_official`, `_v2`, trailing digits), map homoglyphs & leetspeak to canonical ASCII lowercase.
2. **Similarity:**
   - Exact canonical match after normalization: `0.90` (unless generic stopword).
   - Otherwise: `0.60 * JaroWinkler(norm_a, norm_b) + 0.40 * PhoneticMatch(norm_a, norm_b)`.

## 2. Legal Safety
100% passive string analysis on already-collected public handles.

## 3. Exact False-Positive Failure Modes
- **Generic/Role Handles:** `admin`, `support`, `vendor`, `darknet`, `shop`, `crypto` collide across thousands of unrelated actors. **Mitigation:** Generic-handle stoplist caps score at `<= 0.15` and sets `weight_multiplier = 0.10`.
- **Short Handles (`len < 5`):** High collision rate for 3–4 char handles; scaled down by `min(1.0, len / 6.0)`.
