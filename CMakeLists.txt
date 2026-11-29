cmake_minimum_required (VERSION 3.20)

project("etaHEN-SDK")

set(PROJECT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_ROOT}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${PROJECT_ROOT}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_ROOT}/lib)	# static libs are archive

include_directories	(SYSTEM "${PROJECT_ROOT}/include")
include_directories(SYSTEM "${PS5_PAYLOAD_SDK}")
include_directories(SYSTEM "${PS5_PAYLOAD_SDK}/include")

add_subdirectory(libhijacker)
add_subdirectory(libNidResolver)
add_subdirectory(libelfldr)
add_subdirectory(libelfloader)
add_subdirectory(libSelfDecryptor)
add_subdirectory(Plugin_samples/Plugin-Loader-v3.08)
add_subdirectory(Plugin_samples/Plugin-Loader-v3.09)
add_subdirectory(Plugin_samples/Plugin-Loader-v3.20)
add_subdirectory(Plugin_samples/itemzflow_xml_patches)