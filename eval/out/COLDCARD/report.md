# flawdisc report: COLDCARD

- target: `https://github.com/Coldcard/firmware/tree/bcc2c382a324690a2fcf972c0bac3b79bf923f7b`
- scanned commit: `bcc2c382a324` (2026-07-21T12:37:50-04:00)
- stars: , tags: 193, releases: 
- repo age: 3060 days, last commit: 1 days ago
- files scanned: 3501, history commits examined: 109
- findings: critical 2, low 14, info 1

## [CRITICAL] `#ifndef MICROPY_HW_ENABLE_RNG` passes although project sets MICROPY_HW_ENABLE_RNG=(0) - the 'require hardware RNG' #error never fires
- rule `BUILD-GUARD-DEFEATED` | category `compile_path` | confidence high | origin vendored
- location: `external/libngu/ngu/random.c:28`

- evidence: `# ifndef MICROPY_HW_ENABLE_RNG | # error "get a HW TRNG plz" # endif #endif`
  - configured: stm32/COLDCARD/mpconfigboard.h:77  #define MICROPY_HW_ENABLE_RNG (0)
  - presence tests (#ifdef/#ifndef/defined) are true for a macro defined as 0; use `#if !NAME`
- introduced: `537519a82925` on 2025-06-02

## [CRITICAL] exported RNG symbol rng_get() resolves to a software PRNG under the project build configuration
- rule `BUILD-SWPRNG-ACTIVE` | category `compile_path` | confidence high | origin vendored
- location: `external/micropython/ports/stm32/rng.c:96` in `rng_get()`
- effective entropy: ~32-40 (state seeded from RTC->, SysTick, UNIQUE_ID)
- evidence: `uint32_t rng_get(void) {`
  - configured: stm32/COLDCARD/mpconfigboard.h:77  MICROPY_HW_ENABLE_RNG = (0)
  - branch: #if !(MICROPY_HW_ENABLE_RNG) -> ACTIVE
  - rng_get() implemented by software PRNG (yasmarang)
  - compiled: rng.c listed in external/micropython/ports/stm32/Makefile:328 rng.c \
  - selected by project build: stm32/shared.mk:16 PORT_TOP = $(MPY_TOP)/ports/stm32
  - consumer: external/libngu/ngu/random.c:24 extern uint32_t rng_get(void);
  - consumer: external/libngu/ngu/random.c:26 # define CHIP_TRNG_32() rng_get()
  - consumer: external/micropython/ports/stm32/lwip_inc/lwipopts.h:43 extern uint32_t rng_get(void);
  - hardware RNG reader rng_get_or_fault() at stm32/COLDCARD/rng.c:61 is static -> cannot satisfy extern rng_get()
  - hardware RNG reader pyb_rng_get() at stm32/COLDCARD/rng.c:86 is static -> cannot satisfy extern rng_get()
  - key generation site: shared/seed.py:605 generate_seed(): seed = ngu.random.bytes(32)
- introduced: `4107246f8a08` on 2025-01-21
