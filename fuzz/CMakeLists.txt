# Fuzz targets (M3). For WAMR's loaders (#182): WAMR's runtime as the aot kernel configures it
# (unikernel/pins.sh's WAMR_CMAKE_FLAGS_AOT, passed in by fuzz/build.sh, which then checks the
# defines against unikernel/app/wamr-sources-aot.uk), for Linux, under libFuzzer,
# AddressSanitizer and UBSan. For the guest's parsers (#183): unikernel/app's files and
# Unikraft's lib/ukcpio, unchanged, over fuzz/shim.
cmake_minimum_required(VERSION 3.14)
project(wasmbox_fuzz C ASM)

if(NOT DEFINED WAMR_ROOT_DIR)
  message(FATAL_ERROR "WAMR_ROOT_DIR: the patched WAMR checkout (fuzz/build.sh)")
endif()
set(WAMR_BUILD_PLATFORM linux)
set(WAMR_BUILD_TARGET AARCH64)
# The product's sources come from WAMR's Linux CMake file (unikernel/gen-wamr-sources.sh),
# which turns reference types on unless told otherwise; runtime_lib.cmake alone doesn't.
if(NOT DEFINED WAMR_BUILD_REF_TYPES)
  set(WAMR_BUILD_REF_TYPES 1)
endif()

# AddressSanitizer stops the run on any invalid access, use after free or leak: those are the
# findings. UBSan reports and goes on (fuzz/run.sh collects each site once): undefined behavior
# that never reaches memory, such as a pointer computed before its bound is checked, is worth
# listing, not worth stopping for. Not its alignment check: WAMR stores unaligned on purpose (the
# fast interpreter's compiled code, wasm_loader.c's STORE_PTR; the AOT PLT's symbol addresses),
# which AArch64 allows.
set(SAN "-fsanitize=address,undefined -fno-sanitize=alignment -fno-omit-frame-pointer")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O1 ${SAN} -fsanitize=fuzzer-no-link")
set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -g")

include(${WAMR_ROOT_DIR}/build-scripts/runtime_lib.cmake)
add_library(vmlib STATIC ${WAMR_RUNTIME_LIB_SOURCE})

foreach(t wasm aot)
  add_executable(fuzz-${t} targets/load.c)
  target_link_libraries(fuzz-${t} vmlib m dl pthread)
  target_link_options(fuzz-${t} PRIVATE -fsanitize=fuzzer,address,undefined)
  target_compile_options(fuzz-${t} PRIVATE -Wall -Wextra -Werror)
endforeach()
target_compile_definitions(fuzz-aot PRIVATE AOT)

# The guest's parsers. The shim's headers come first: they stand for Unikraft's. From
# Unikraft itself: lib/ukcpio (the extractor and its header) and uk/compat_list.h.
if(NOT DEFINED UK_ROOT_DIR)
  message(FATAL_ERROR "UK_ROOT_DIR: the patched Unikraft checkout (fuzz/build.sh)")
endif()
set(APP ${CMAKE_CURRENT_SOURCE_DIR}/../unikernel/app)
add_library(guest STATIC shim/shim.c targets/grants_unit.c ${UK_ROOT_DIR}/lib/ukcpio/cpio.c)
target_include_directories(guest PUBLIC shim ${APP} ${WAMR_ROOT_DIR}/core/iwasm/include
  ${UK_ROOT_DIR}/lib/ukcpio/include ${UK_ROOT_DIR}/include)
target_compile_definitions(guest PUBLIC _GNU_SOURCE)
# Ours, and the product's files, without a warning; Unikraft's as it is.
set_source_files_properties(shim/shim.c targets/grants_unit.c targets/runio_unit.c
  targets/input.c targets/tree.c PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Werror")
foreach(t input input-aot)
  add_executable(fuzz-${t} targets/input.c targets/runio_unit.c)
  target_link_libraries(fuzz-${t} guest)
  target_link_options(fuzz-${t} PRIVATE -fsanitize=fuzzer,address,undefined)
endforeach()
target_compile_definitions(fuzz-input-aot PRIVATE WASMBOX_AOT)
add_executable(fuzz-tree targets/tree.c)
target_link_libraries(fuzz-tree guest)
target_link_options(fuzz-tree PRIVATE -fsanitize=fuzzer,address,undefined)
