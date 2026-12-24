#pragma once

#include <cstddef>
#include <cstdint>

namespace volk::dma::detail::pe {

inline constexpr uint16_t dos_signature = 0x5A4D;
inline constexpr uint32_t nt_signature = 0x00004550;
inline constexpr uint16_t optional_header64_magic = 0x20B;

struct DosHeader {
    uint16_t magic;
    uint8_t unused[58];
    int32_t nt_headers_offset;
};
static_assert(sizeof(DosHeader) == 64);

struct FileHeader {
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_date_stamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t characteristics;
};
static_assert(sizeof(FileHeader) == 20);

// Truncated after size_of_image; use size_of_optional_header, not sizeof, for the real size.
struct OptionalHeader64Prefix {
    uint16_t magic;
    uint8_t unused[54];
    uint32_t size_of_image;
};
static_assert(offsetof(OptionalHeader64Prefix, size_of_image) == 56);

struct NtHeaders64Prefix {
    uint32_t signature;
    FileHeader file_header;
    OptionalHeader64Prefix optional_header;
};
static_assert(offsetof(NtHeaders64Prefix, optional_header) == 24);

struct SectionHeader {
    uint8_t name[8];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint8_t unused[16];
};
static_assert(sizeof(SectionHeader) == 40);

} // namespace volk::dma::detail::pe
