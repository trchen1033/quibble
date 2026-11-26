SET(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR "ARM64")

set(CMAKE_C_COMPILER aarch64-w64-mingw32-clang)
set(CMAKE_CXX_COMPILER aarch64-w64-mingw32-clang++)
set(CMAKE_ASM_COMPILER aarch64-w64-mingw32-clang)
set(CMAKE_AR aarch64-w64-mingw32-ar)
set(CMAKE_RANLIB aarch64-w64-mingw32-ranlib)

set(CMAKE_EXE_LINKER_FLAGS "-static -nodefaultlibs -nostdlib -fuse-ld=lld")

set(CMAKE_C_COMPILER_WORKS 1)
set(CMAKE_CXX_COMPILER_WORKS 1)
