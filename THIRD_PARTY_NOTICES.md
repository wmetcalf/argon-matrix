# Third-party notices

Argon Matrix's license covers the project's own code. Third-party components
retain their copyright and license terms.

- The vendored [PCRE2 license](licenses/PCRE2-LICENCE.md) and
  [SLJIT license](licenses/SLJIT-LICENSE) cover the bundled native regex and JIT code.
  The Rust wrapper supplies an [MIT license](vendor/pcre2-sys/LICENSE-MIT)
  and the [Unlicense](vendor/pcre2-sys/UNLICENSE).
- [Rosetta Squint](licenses/Rosetta-Squint-LICENSE) is used under BSD-2-Clause.
- The optional native `re2` feature links the system [Google RE2 library](https://github.com/google/re2/blob/main/LICENSE).
- See `Cargo.lock` for the exact Rust dependency versions in a locked build.
