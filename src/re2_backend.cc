#include <re2/re2.h>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>

extern "C" {

struct ArgonRe2Span {
    std::size_t start;
    std::size_t end;
};

re2::RE2* argon_re2_compile(const char* pattern, std::size_t len,
                            char* error, std::size_t error_capacity) noexcept {
    try {
        re2::RE2::Options options;
        options.set_encoding(re2::RE2::Options::EncodingLatin1);
        options.set_log_errors(false);
        auto re = std::make_unique<re2::RE2>(re2::StringPiece(pattern, len), options);
        if (re->ok()) {
            return re.release();
        }
        const std::size_t copy_len = std::min(error_capacity, re->error().size());
        std::memcpy(error, re->error().data(), copy_len);
    } catch (...) {
        // Rust owns the output buffer. A null result also covers allocation errors.
    }
    return nullptr;
}

void argon_re2_free(re2::RE2* re) noexcept {
    delete re;
}

// Return 1 for a match, 0 for no match, or -1 for a failed native operation.
int argon_re2_match(const re2::RE2* re, const char* bytes, std::size_t len,
                    std::size_t start, ArgonRe2Span* span) noexcept {
    try {
        re2::StringPiece text(bytes, len);
        re2::StringPiece match;
        if (!re->Match(text, start, len, re2::RE2::UNANCHORED, &match, 1)) {
            return 0;
        }
        if (match.data() == nullptr) {
            return -1;
        }
        const auto offset = static_cast<std::size_t>(match.data() - bytes);
        *span = {offset, offset + match.size()};
        return 1;
    } catch (...) {
        return -1;
    }
}
}
