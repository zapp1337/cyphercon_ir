cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(flamingo)

include(elf_loader)
project_elf(flamingo)
