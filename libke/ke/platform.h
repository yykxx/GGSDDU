#ifndef KE_PLATFORM_H
#define KE_PLATFORM_H

#ifdef KE_FREESTANDING
#ifndef KE_PLATFORM_HEADER
#error "Define KE_PLATFORM_HEADER to the target adapter header"
#else
#include KE_PLATFORM_HEADER
#if !defined(KE_ASSERT) || !defined(KE_MEMSET) || !defined(KE_MEMCPY)
#error "The adapter must define KE_ASSERT, KE_MEMSET and KE_MEMCPY"
#endif
#endif
#else
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define KE_ASSERT(expr) assert(expr)
#define KE_MEMSET memset
#define KE_MEMCPY memcpy
#endif

#endif
