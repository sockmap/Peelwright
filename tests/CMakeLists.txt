add_library(small_fixture SHARED fixtures/small.c fixtures/small.def fixtures/small.rc)
set_target_properties(small_fixture PROPERTIES OUTPUT_NAME small)
target_compile_options(small_fixture PRIVATE $<$<COMPILE_LANGUAGE:C>:/W4 /GS->)
target_link_options(small_fixture PRIVATE /NODEFAULTLIB /ENTRY:Start /DELAYLOAD:user32.dll /IGNORE:4199 /DEBUG:NONE
                    /INCREMENTAL:NO /MANIFEST:NO)
target_link_libraries(small_fixture PRIVATE kernel32 user32)

add_executable(test_core unit/test_core.c)
target_include_directories(test_core PRIVATE ../src/core)
target_link_libraries(test_core PRIVATE peelwright peelwright_options)

add_executable(test_shared unit/test_shared.c)
target_link_libraries(test_shared PRIVATE peelwright_shared peelwright_options)

add_test(NAME basics COMMAND test_core basics $<TARGET_FILE:small_fixture>)
add_test(NAME truncation COMMAND test_core truncation $<TARGET_FILE:small_fixture>)
add_test(NAME corruption COMMAND test_core corruption $<TARGET_FILE:small_fixture>)
foreach(seed 11 2027 90001)
  add_test(NAME mutation_${seed} COMMAND test_core mutation $<TARGET_FILE:small_fixture> ${seed})
endforeach()
add_test(NAME shared_library COMMAND test_shared $<TARGET_FILE:small_fixture>)
set_tests_properties(shared_library PROPERTIES ENVIRONMENT_MODIFICATION
                     "PATH=path_list_prepend:$<TARGET_FILE_DIR:peelwright_shared>")
