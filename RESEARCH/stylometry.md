# Research Brief: Anti-LLM Stylometry & Linguistic DNA

## 1. Methodology
Combines classical forensic authorship attribution with an automated Anti-LLM guardrail:
- **Burrows' Delta:** Z-score distance over a curated function-word vocabulary (`the`, `and`, `of`, `to`, `in`, `for`, `via`, `with`, etc.), converted to similarity via `exp(-delta / scale)`.
- **Character N-Grams (3–5):** TF-normalized character 3-to-5-gram cosine similarity, capturing morphological habits, abbreviations, and cross-lingual transliteration without relying on English-only stemmers.
- **Punctuation & Typo Persistence:** Measures double-spacing, exclamation/ellipsis habits, and shared rare/misspelled tokens.
- **Anti-LLM Guardrail:** LLM-rewritten vendor descriptions exhibit low sentence-length variance (low burstiness), uniform clause length, and high boilerplate transition density. When detected, `weight_multiplier` is automatically downgraded (`0.25`) to prevent false-positive attribution between unrelated vendors who both used an LLM to polish listings.

## 2. Edge Cases & False-Positive Scenarios
- **Short Texts (< 25 words):** Burrows' Delta is unstable on very short snippets; confidence is scaled down proportionally when token count is below 30.
- **Template Market Boilerplate:** Darknet markets enforce shipping/PGP headers; stylometry focuses on function words, n-grams, and punctuation quirks rather than shared nouns.
