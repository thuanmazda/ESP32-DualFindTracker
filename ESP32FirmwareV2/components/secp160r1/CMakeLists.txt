file(TO_CMAKE_PATH "$ENV{IDF_PATH}" IDF_PATH_CMAKE)
set(MICRO_ECC_DIR "${IDF_PATH_CMAKE}/components/bootloader/subproject/components/micro-ecc/micro-ecc")

if(NOT EXISTS "${MICRO_ECC_DIR}/uECC.c")
    message(FATAL_ERROR "micro-ecc uECC.c not found at ${MICRO_ECC_DIR}. Use ESP-IDF v5.2.7 or initialize the micro-ecc submodule.")
endif()

idf_component_register(
    SRCS "secp160r1.c"
    INCLUDE_DIRS "."
    PRIV_INCLUDE_DIRS "${MICRO_ECC_DIR}"
)
