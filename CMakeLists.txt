cmake_minimum_required(VERSION 3.24)
project(Peelwright VERSION 1.0.0 LANGUAGES C RC)

if(NOT MSVC)
  message(FATAL_ERROR "Peelwright is built with the Microsoft C compiler.")
endif()

option(PEELWRIGHT_REPORT_UI "Build the React report and embed it in the command line tool" OFF)
option(PEELWRIGHT_ASAN "Build with AddressSanitizer" OFF)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_library(peelwright_options INTERFACE)
target_compile_options(peelwright_options INTERFACE $<$<COMPILE_LANGUAGE:C>:/W4 /WX /utf-8 /guard:cf /GS /sdl>)
target_compile_definitions(peelwright_options INTERFACE PEELWRIGHT_VERSION="${PROJECT_VERSION}")
target_link_options(peelwright_options INTERFACE /WX /DYNAMICBASE /NXCOMPAT)
if(PEELWRIGHT_ASAN)
  target_compile_options(peelwright_options INTERFACE $<$<COMPILE_LANGUAGE:C>:/fsanitize=address /Zi>)
  target_link_options(peelwright_options INTERFACE /INCREMENTAL:NO /DEBUG)
else()
  target_link_options(peelwright_options INTERFACE /guard:cf)
  if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    target_link_options(peelwright_options INTERFACE /HIGHENTROPYVA /CETCOMPAT)
  endif()
endif()

set(PEELWRIGHT_SOURCES
  src/core/api.c src/core/bytes.c src/core/checks.c src/core/compare.c src/core/names.c
  src/core/parse.c src/core/parse_debug.c src/core/parse_exports.c src/core/parse_headers.c
  src/core/parse_imports.c src/core/parse_layout.c src/core/parse_resources.c
  src/core/parse_version.c src/core/render_json.c src/core/render_text.c src/core/sha256.c
  src/core/strings.c src/core/text.c)

add_library(peelwright STATIC ${PEELWRIGHT_SOURCES})
target_include_directories(peelwright PUBLIC
  $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(peelwright PRIVATE $<BUILD_INTERFACE:peelwright_options>)

add_library(peelwright_shared SHARED ${PEELWRIGHT_SOURCES})
set_target_properties(peelwright_shared PROPERTIES RUNTIME_OUTPUT_NAME peelwright-1 ARCHIVE_OUTPUT_NAME peelwright-1)
target_compile_definitions(peelwright_shared PUBLIC PEELWRIGHT_SHARED PRIVATE PEELWRIGHT_BUILDING)
target_include_directories(peelwright_shared PUBLIC
  $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(peelwright_shared PRIVATE $<BUILD_INTERFACE:peelwright_options>)

add_executable(peelwright_cli src/cli/main.c src/cli/options.c src/cli/output.c src/cli/scan.c)
set_target_properties(peelwright_cli PROPERTIES OUTPUT_NAME peelwright)
target_include_directories(peelwright_cli PRIVATE src/core)
target_link_libraries(peelwright_cli PRIVATE peelwright peelwright_options)

if(PEELWRIGHT_REPORT_UI)
  add_subdirectory(ui)
endif()

include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

include(GNUInstallDirs)
install(TARGETS peelwright peelwright_shared peelwright_cli)
install(FILES include/peelwright/peelwright.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/peelwright)
