#pragma once

#include <string_view>

typedef struct {
    unsigned int x;
    unsigned int y;
} text_pos;

EFI_STATUS info_register(EFI_BOOT_SERVICES* bs);

void print_error(const char* func, EFI_STATUS Status);
void print_string(std::string_view s);
void serial_print(std::string_view s);
void serial_exit_boot_services();
#ifdef __aarch64__
uintptr_t serial_mmio_address();
#endif
void draw_text_ft(std::string_view s, text_pos& p, uint32_t bg_colour, uint32_t fg_colour);
void init_gop_console();
EFI_STATUS load_font();

extern bool gop_console;
