#![forbid(unsafe_code)]

//! Zero-ReDoS secret and PII scanner/redactor (`aho-corasick` + finite-automata
//! `regex` + Luhn + context-aware Shannon entropy) and linear-time tool-poisoning
//! / indirect prompt-injection heuristic analyzer.
