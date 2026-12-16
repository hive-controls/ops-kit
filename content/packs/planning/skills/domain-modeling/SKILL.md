---
name: domain-modeling
description: Design deep modules with shallow interfaces, explicit state invariants, and a ubiquitous domain glossary.
---

# Domain Modeling

Shape core domain boundaries around deep modules (rich functionality behind simple interfaces) before coding.

## Procedure
1. **Define Ubiquitous Glossary:** Name core domain nouns and state transitions concisely; eliminate synonymous or ambiguous labels across code and docs.
2. **Design Deep Interfaces:** Group cohesive invariants inside well-encapsulated modules; avoid pass-through wrappers, leaky storage details, or fragmented micro-classes.
3. **Make Illegal States Unrepresentable:** Encode lifecycle constraints, ownership boundaries, and failure variants explicitly in types and schemas.
4. **Verify Caller Ergonomics:** Sketch 2-3 real call sites and failure paths to confirm callers stay thin while invariants hold at the module boundary.
