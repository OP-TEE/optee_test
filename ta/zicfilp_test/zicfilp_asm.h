/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, RISCStar Solutions Limited
 */

#ifndef ZICFILP_TEST_ASM_H
#define ZICFILP_TEST_ASM_H

void zicfilp_indirect_jump(void (*fn)(void));
void zicfilp_non_lpad_target(void);

#endif /* ZICFILP_TEST_ASM_H */
