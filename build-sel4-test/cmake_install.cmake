# Install script for directory: C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0

# Set the install prefix
if(NOT DEFINED CMAKE_INSTALL_PREFIX)
  set(CMAKE_INSTALL_PREFIX "C:/Program Files (x86)/seL4")
endif()
string(REGEX REPLACE "/$" "" CMAKE_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}")

# Set the install configuration name.
if(NOT DEFINED CMAKE_INSTALL_CONFIG_NAME)
  if(BUILD_TYPE)
    string(REGEX REPLACE "^[^A-Za-z0-9_]+" ""
           CMAKE_INSTALL_CONFIG_NAME "${BUILD_TYPE}")
  else()
    set(CMAKE_INSTALL_CONFIG_NAME "None")
  endif()
  message(STATUS "Install configuration: \"${CMAKE_INSTALL_CONFIG_NAME}\"")
endif()

# Set the component getting installed.
if(NOT CMAKE_INSTALL_COMPONENT)
  if(COMPONENT)
    message(STATUS "Install component: \"${COMPONENT}\"")
    set(CMAKE_INSTALL_COMPONENT "${COMPONENT}")
  else()
    set(CMAKE_INSTALL_COMPONENT)
  endif()
endif()

# Is this installation the result of a crosscompile?
if(NOT DEFINED CMAKE_CROSSCOMPILING)
  set(CMAKE_CROSSCOMPILING "TRUE")
endif()

# Set path to fallback-tool for dependency-resolution.
if(NOT DEFINED CMAKE_OBJDUMP)
  set(CMAKE_OBJDUMP "C:/Users/Akash.J/llvm-mingw/llvm-mingw-20260908-ucrt-x86_64/bin/llvm-objdump.exe")
endif()

if(NOT CMAKE_INSTALL_LOCAL_ONLY)
  # Include the install script for the subdirectory.
  include("C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/cmake_install.cmake")
endif()

if(CMAKE_INSTALL_COMPONENT STREQUAL "Unspecified" OR NOT CMAKE_INSTALL_COMPONENT)
  file(INSTALL DESTINATION "${CMAKE_INSTALL_PREFIX}/bin" TYPE EXECUTABLE FILES "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/kernel.elf")
  if(EXISTS "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/bin/kernel.elf" AND
     NOT IS_SYMLINK "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/bin/kernel.elf")
    if(CMAKE_INSTALL_DO_STRIP)
      execute_process(COMMAND "C:/Users/Akash.J/llvm-mingw/llvm-mingw-20260908-ucrt-x86_64/bin/llvm-strip.exe" "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/bin/kernel.elf")
    endif()
  endif()
endif()

if(CMAKE_INSTALL_COMPONENT STREQUAL "Unspecified" OR NOT CMAKE_INSTALL_COMPONENT)
  file(INSTALL DESTINATION "${CMAKE_INSTALL_PREFIX}/libsel4/include" TYPE DIRECTORY FILES
    "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/include/"
    "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/arch_include/x86/"
    "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/sel4_arch_include/x86_64/"
    "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/sel4_plat_include/pc99/"
    "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/mode_include/64/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/include/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/arch_include/x86/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/sel4_arch_include/x86_64/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/gen_config/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/gen_config/"
    "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/libsel4/autoconf/"
    FILES_MATCHING REGEX "/[^/]*\\.h$" REGEX "/[^/]*\\.pbf$" REGEX "/api\\/syscall\\.xml$" REGEX "/api\\/syscall\\.xsd$" REGEX "/object\\-api[^/]*\\.xml$" REGEX "/gen\\_config\\.json$")
endif()

if(CMAKE_INSTALL_COMPONENT STREQUAL "Unspecified" OR NOT CMAKE_INSTALL_COMPONENT)
  file(INSTALL DESTINATION "${CMAKE_INSTALL_PREFIX}/libsel4/src" TYPE DIRECTORY FILES "C:/Users/Akash.J/Documents/Os Kash Try/seL4-17.0.0/libsel4/src/")
endif()

string(REPLACE ";" "\n" CMAKE_INSTALL_MANIFEST_CONTENT
       "${CMAKE_INSTALL_MANIFEST_FILES}")
if(CMAKE_INSTALL_LOCAL_ONLY)
  file(WRITE "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/install_local_manifest.txt"
     "${CMAKE_INSTALL_MANIFEST_CONTENT}")
endif()
if(CMAKE_INSTALL_COMPONENT)
  if(CMAKE_INSTALL_COMPONENT MATCHES "^[a-zA-Z0-9_.+-]+$")
    set(CMAKE_INSTALL_MANIFEST "install_manifest_${CMAKE_INSTALL_COMPONENT}.txt")
  else()
    string(MD5 CMAKE_INST_COMP_HASH "${CMAKE_INSTALL_COMPONENT}")
    set(CMAKE_INSTALL_MANIFEST "install_manifest_${CMAKE_INST_COMP_HASH}.txt")
    unset(CMAKE_INST_COMP_HASH)
  endif()
else()
  set(CMAKE_INSTALL_MANIFEST "install_manifest.txt")
endif()

if(NOT CMAKE_INSTALL_LOCAL_ONLY)
  file(WRITE "C:/Users/Akash.J/Documents/Os Kash Try/build-sel4-test/${CMAKE_INSTALL_MANIFEST}"
     "${CMAKE_INSTALL_MANIFEST_CONTENT}")
endif()
