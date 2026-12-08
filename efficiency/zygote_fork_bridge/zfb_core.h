/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ZFB_CORE_H
#define _ZFB_CORE_H

#include "zfb_uapi.h"

long zfb_try_prctl(int option, unsigned long arg2, unsigned long arg3,
		   unsigned long arg4, unsigned long arg5);

#endif /* _ZFB_CORE_H */
