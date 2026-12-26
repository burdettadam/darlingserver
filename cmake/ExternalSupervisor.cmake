# Linked by the independent launch service, never by the guest loader.
add_library(dserver_external_supervisor STATIC EXCLUDE_FROM_ALL
	${CMAKE_CURRENT_LIST_DIR}/../src/external-supervisor.cpp
	${CMAKE_CURRENT_LIST_DIR}/../src/utility.cpp)
target_include_directories(dserver_external_supervisor PUBLIC
	${CMAKE_CURRENT_LIST_DIR}/../internal-include ${CMAKE_CURRENT_LIST_DIR}/../include)
target_compile_features(dserver_external_supervisor PUBLIC cxx_std_17)
