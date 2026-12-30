#ifndef MOCK_BCRYPT_H
#define MOCK_BCRYPT_H
/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
 *
 * This software is licensed as described in the file COPYING, which
 * you should have received as part of this distribution. The terms
 * are also available at https://curl.se/docs/copyright.html.
 *
 * You may opt to use, copy, modify, merge, publish, distribute and/or sell
 * copies of the Software, and permit persons to whom the Software is
 * furnished to do so, under the terms of the COPYING file.
 *
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
 * KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/

/*
 * Mock Windows CNG (bcrypt.h) header for Schannel mockup on non-Windows.
 */

#include "windows.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char *PUCHAR;
typedef PVOID BCRYPT_ALG_HANDLE;
typedef PVOID BCRYPT_HASH_HANDLE;

#ifndef BCRYPT_SUCCESS
#define BCRYPT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef BCRYPT_MD5_ALGORITHM
#define BCRYPT_MD5_ALGORITHM    L"MD5"
#endif
#ifndef BCRYPT_SHA1_ALGORITHM
#define BCRYPT_SHA1_ALGORITHM   L"SHA1"
#endif
#ifndef BCRYPT_SHA256_ALGORITHM
#define BCRYPT_SHA256_ALGORITHM L"SHA256"
#endif
#ifndef BCRYPT_SHA512_ALGORITHM
#define BCRYPT_SHA512_ALGORITHM L"SHA512"
#endif

NTSTATUS WINAPI BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *phAlgorithm,
                                            LPCWSTR pszAlgId,
                                            LPCWSTR pszImplementation,
                                            ULONG dwFlags);

NTSTATUS WINAPI BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm,
                                             ULONG dwFlags);

NTSTATUS WINAPI BCryptCreateHash(BCRYPT_ALG_HANDLE hAlgorithm,
                                 BCRYPT_HASH_HANDLE *phHash,
                                 PUCHAR pbHashObject,
                                 ULONG cbHashObject,
                                 PUCHAR pbSecret,
                                 ULONG cbSecret,
                                 ULONG dwFlags);

NTSTATUS WINAPI BCryptHashData(BCRYPT_HASH_HANDLE hHash,
                               PUCHAR pbInput,
                               ULONG cbInput,
                               ULONG dwFlags);

NTSTATUS WINAPI BCryptFinishHash(BCRYPT_HASH_HANDLE hHash,
                                 PUCHAR pbOutput,
                                 ULONG cbOutput,
                                 ULONG dwFlags);

NTSTATUS WINAPI BCryptDestroyHash(BCRYPT_HASH_HANDLE hHash);

#ifdef __cplusplus
}
#endif

#endif /* MOCK_BCRYPT_H */
