#include <assert.h>
#include <elf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vexcore.h"

#ifndef R_AARCH64_JUMP_SLOT
  #define R_AARCH64_JUMP_SLOT 1026u
#endif

static void test_hashes(void) {
  assert(vexcore_elf_hash(NULL) == 0);
  assert(vexcore_elf_hash("") == 0);
  assert(vexcore_elf_hash("printf") == 0x077905a6u);

  assert(vexcore_gnu_hash(NULL) == 5381u);
  assert(vexcore_gnu_hash("") == 5381u);
  assert(vexcore_gnu_hash("printf") == 0x156b2bb8u);
}

static void test_gnu_lookup(void) {
  static const char dynstr[] = "\0foo\0bar\0";
  struct vexcore_symbol syms[3] = {
    { .st_name = 0, .st_info = 0, .st_shndx = SHN_UNDEF, .st_value = 0 },
    { .st_name = 1, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC), .st_shndx = 1, .st_value = 0x1000 },
    { .st_name = 5, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT), .st_shndx = 1, .st_value = 0x2000 },
  };

  uint32_t h_foo = vexcore_gnu_hash("foo");
  uint32_t h_bar = vexcore_gnu_hash("bar");
  const size_t bits = sizeof(uintptr_t) * 8u;
  uintptr_t bloom[1] = {
    ((uintptr_t)1u << (h_foo % bits)) | ((uintptr_t)1u << ((h_foo >> 6) % bits)) |
    ((uintptr_t)1u << (h_bar % bits)) | ((uintptr_t)1u << ((h_bar >> 6) % bits))
  };
  uint32_t bucket[1] = { 1 };
  uint32_t chain[2] = { (h_foo & ~1u), (h_bar | 1u) };

  unsigned char stype = 0;
  uintptr_t addr = vexcore_gnu_lookup(syms, 3, dynstr, sizeof(dynstr),
                                      1, 1, 1, 6, bloom, bucket, chain,
                                      "bar", h_bar, &stype);
  assert(addr == 0x2000);
  assert(stype == STT_OBJECT);

  /* Miss on unknown symbol */
  assert(vexcore_gnu_lookup(syms, 3, dynstr, sizeof(dynstr),
                            1, 1, 1, 6, bloom, bucket, chain,
                            "baz", vexcore_gnu_hash("baz"), &stype) == 0);

  /* Malformed bucket index past dynsym_count */
  uint32_t bad_bucket[1] = { 99 };
  assert(vexcore_gnu_lookup(syms, 3, dynstr, sizeof(dynstr),
                            1, 1, 1, 6, bloom, bad_bucket, chain,
                            "foo", h_foo, &stype) == 0);

  /* Malformed st_name past dynstr_size */
  syms[1].st_name = 9999;
  assert(vexcore_gnu_lookup(syms, 3, dynstr, sizeof(dynstr),
                            1, 1, 1, 6, bloom, bucket, chain,
                            "foo", h_foo, &stype) == 0);
}

static void test_elf_lookup(void) {
  static const char dynstr[] = "\0alpha\0beta\0";
  struct vexcore_symbol syms[3] = {
    { .st_name = 0, .st_info = 0, .st_shndx = SHN_UNDEF, .st_value = 0 },
    { .st_name = 1, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC), .st_shndx = 1, .st_value = 0x3000 },
    { .st_name = 7, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC), .st_shndx = 1, .st_value = 0x4000 },
  };
  uint32_t bucket[1] = { 1 };
  uint32_t chain[3] = { 0, 2, 0 };

  unsigned char stype = 0;
  uintptr_t addr = vexcore_elf_lookup(syms, 3, dynstr, sizeof(dynstr),
                                      1, bucket, chain,
                                      "beta", vexcore_elf_hash("beta"), &stype);
  assert(addr == 0x4000);
  assert(stype == STT_FUNC);

  /* Cyclic chain must terminate and return 0 */
  uint32_t cyclic_chain[3] = { 0, 2, 1 };
  assert(vexcore_elf_lookup(syms, 3, dynstr, sizeof(dynstr),
                            1, bucket, cyclic_chain,
                            "missing", vexcore_elf_hash("missing"), &stype) == 0);
}

static void test_got_offset(bool use_rela) {
  char path[] = "/tmp/vexcore_got_test_XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);

  uint8_t img[4096];
  memset(img, 0, sizeof(img));

  const uint64_t base_vaddr = 0x10000;
  const uint64_t dyn_off = 0x200;
  const uint64_t sym_off = 0x400;
  const uint64_t str_off = 0x500;
  const uint64_t rel_off = 0x600;

  Elf64_Ehdr *ehdr = (Elf64_Ehdr *)img;
  memcpy(ehdr->e_ident, ELFMAG, SELFMAG);
  ehdr->e_ident[EI_CLASS] = ELFCLASS64;
  ehdr->e_ident[EI_DATA] = ELFDATA2LSB;
  ehdr->e_ehsize = sizeof(Elf64_Ehdr);
  ehdr->e_phoff = sizeof(Elf64_Ehdr);
  ehdr->e_phentsize = sizeof(Elf64_Phdr);
  ehdr->e_phnum = 2;

  Elf64_Phdr *phdrs = (Elf64_Phdr *)(img + ehdr->e_phoff);
  phdrs[0].p_type = PT_LOAD;
  phdrs[0].p_offset = 0;
  phdrs[0].p_vaddr = base_vaddr;
  phdrs[0].p_filesz = sizeof(img);
  phdrs[0].p_memsz = sizeof(img);

  phdrs[1].p_type = PT_DYNAMIC;
  phdrs[1].p_offset = dyn_off;
  phdrs[1].p_vaddr = base_vaddr + dyn_off;
  phdrs[1].p_filesz = 6 * sizeof(Elf64_Dyn);

  Elf64_Dyn *dyn = (Elf64_Dyn *)(img + dyn_off);
  dyn[0].d_tag = DT_SYMTAB;   dyn[0].d_un.d_ptr = base_vaddr + sym_off;
  dyn[1].d_tag = DT_STRTAB;   dyn[1].d_un.d_ptr = base_vaddr + str_off;
  dyn[2].d_tag = DT_JMPREL;   dyn[2].d_un.d_ptr = base_vaddr + rel_off;
  dyn[3].d_tag = DT_PLTREL;   dyn[3].d_un.d_val = use_rela ? DT_RELA : DT_REL;
  dyn[4].d_tag = DT_PLTRELSZ; dyn[4].d_un.d_val = use_rela ? (2 * sizeof(Elf64_Rela)) : (2 * sizeof(Elf64_Rel));
  dyn[5].d_tag = DT_NULL;     dyn[5].d_un.d_val = 0;

  Elf64_Sym *syms = (Elf64_Sym *)(img + sym_off);
  syms[1].st_name = 1;
  syms[2].st_name = 7;

  memcpy(img + str_off, "\0other\0__libc_init\0", 19);

  if (use_rela) {
    Elf64_Rela *rela = (Elf64_Rela *)(img + rel_off);
    rela[0].r_offset = 0x12000;
    rela[0].r_info = ELF64_R_INFO(1, R_AARCH64_JUMP_SLOT);
    rela[1].r_offset = 0x12008;
    rela[1].r_info = ELF64_R_INFO(2, R_AARCH64_JUMP_SLOT);
  } else {
    Elf64_Rel *rel = (Elf64_Rel *)(img + rel_off);
    rel[0].r_offset = 0x12000;
    rel[0].r_info = ELF64_R_INFO(1, R_AARCH64_JUMP_SLOT);
    rel[1].r_offset = 0x12008;
    rel[1].r_info = ELF64_R_INFO(2, R_AARCH64_JUMP_SLOT);
  }

  ssize_t written = write(fd, img, sizeof(img));
  assert(written == (ssize_t)sizeof(img));
  close(fd);

  uint64_t bias = 0, got_off = 0;
  assert(vexcore_got_offset(path, "__libc_init", &bias, &got_off));
  assert(bias == base_vaddr);
  assert(got_off == 0x12008);

  assert(!vexcore_got_offset(path, "nonexistent", &bias, &got_off));

  unlink(path);
}

int main(void) {
  test_hashes();
  test_gnu_lookup();
  test_elf_lookup();
  test_got_offset(true);
  test_got_offset(false);
  printf("test_vexcore: all tests passed\n");
  return 0;
}
