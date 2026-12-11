cppflags-$(CFG_TA_FLOAT_SUPPORT) += -DCFG_TA_FLOAT_SUPPORT=1
cppflags-$(WITH_TLS_TESTS) += -DWITH_TLS_TESTS=1
cppflags-$(WITH_CXX_TESTS) += -DWITH_CXX_TESTS=1

global-incdirs-y += include
global-incdirs-y += ../crypt/include
global-incdirs-y += ../os_test_lib/include
cflags-y += -Wno-float-equal
srcs-y += init.c
srcs-y += os_test.c
srcs-y += ta_entry.c
srcs-$(CFG_TA_FLOAT_SUPPORT) += test_float_subj.c
ifeq ($(WITH_CXX_TESTS),y)
# Profiling (-pg) is disabled for C++ tests because in case it is used for
# function tracing (CFG_FTRACE_SUPPORT=y) then the exception handling code in
# the C++ runtime won't be able to unwind the (modified) stack.
# https://github.com/OP-TEE/optee_os/issues/4022
srcs-y += cxx_tests.cpp
cxxflags-remove-cxx_tests.cpp-y += -pg
srcs-y += cxx_tests_c.c
cflags-remove-cxx_tests_c.c-y += -pg
endif
ifeq ($(sm),ta_arm64)
srcs-$(CFG_TA_PAUTH) += pauth_a64.S
srcs-$(CFG_TA_PAUTH) += ta_arm_pauth.c
# -march=armv8.3-a enables the non-nops instructions for PAC. We are using one
#  such instruction in the PAC test.
cflags-$(CFG_TA_PAUTH) += -march=armv8.3-a
endif
ifneq ($(filter ta_rv32 ta_rv64,$(sm)),)
srcs-y += riscv_fp_ctx.c
srcs-y += riscv_fp_ctx_rv.S
endif
ifeq ($(sm),ta_rv64)
srcs-y += riscv_vector_ctx.c
srcs-y += riscv_vector_ctx_rv64.S
# riscv_vector_ctx.c and riscv_vector_ctx_rv64.S are guarded by __riscv_v; opt
# in to V (the core dev-kit no longer forces it) when the core supports vector
# context switching. The vector asm uses '.option arch', so -march only serves
# to define __riscv_v for the C and assembly preprocessors.
cflags-$(CFG_RISCV_ISA_V) += -march=rv64imafdcv_zicsr_zifencei
aflags-$(CFG_RISCV_ISA_V) += -march=rv64imafdcv_zicsr_zifencei
endif
srcs-y += attestation.c
srcs-y += aslr.c
srcs-y += stack_protector.c
