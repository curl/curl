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
 * mock_x509.c - X.509 name string and extension decoding mocks.
 *
 * Implements:
 *   CertGetNameStringA, CertGetNameStringW
 *   CertFindExtension, CryptDecodeObjectEx
 */

#include "mock_internal.h"

static char *get_cert_cn(X509 *x509, size_t *out_len)
{
  X509_NAME *subject;
  int loc;

  if(!x509)
    return NULL;

  subject = X509_get_subject_name(x509);
  if(!subject)
    return NULL;

  loc = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
  if(loc >= 0) {
    X509_NAME_ENTRY *ne = X509_NAME_get_entry(subject, loc);
    if(ne) {
      ASN1_STRING *str = X509_NAME_ENTRY_get_data(ne);
      if(str) {
        const char *cn = (const char *)ASN1_STRING_get0_data(str);
        int len = ASN1_STRING_length(str);
        if(cn && len > 0 && !memchr(cn, '\0', (size_t)len)) {
          char *res = malloc((size_t)len + 1);
          if(res) {
            memcpy(res, cn, (size_t)len);
            res[len] = '\0';
            if(out_len)
              *out_len = (size_t)len;
            return res;
          }
        }
      }
    }
  }
  return NULL;
}

DWORD WINAPI CertGetNameStringA(PCCERT_CONTEXT pCertContext, DWORD dwType,
                                DWORD dwFlags, void *pvTypePara,
                                LPSTR pszNameString, DWORD cchNameString)
{
  mock_cert_context_t *mc;
  X509 *x509;
  (void)pvTypePara;

  if(!pCertContext)
    return 0;

  mc = (mock_cert_context_t *)UNCONST(pCertContext);
  x509 = mc->x509;
  if(!x509)
    return 0;

  if(dwType == CERT_NAME_DNS_TYPE &&
     (dwFlags & CERT_NAME_SEARCH_ALL_NAMES_FLAG)) {
    GENERAL_NAMES *sans = (GENERAL_NAMES *)
      X509_get_ext_d2i(x509, NID_subject_alt_name, NULL, NULL);
    int sn = sans ? sk_GENERAL_NAME_num(sans) : 0;
    int j;
    int dns_count = 0;
    size_t total_len = 0;

    for(j = 0; j < sn; j++) {
      GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, j);
      if(gn && gn->type == GEN_DNS) {
        const char *dns = (const char *)ASN1_STRING_get0_data(gn->d.dNSName);
        int dns_len = ASN1_STRING_length(gn->d.dNSName);
        if(dns) {
          if(dns_len < 0 || memchr(dns, '\0', (size_t)dns_len)) {
            GENERAL_NAMES_free(sans);
            return 0;
          }
          if(dns_len > 0) {
            dns_count++;
            total_len += (size_t)dns_len + 1;
          }
        }
      }
    }

    if(dns_count > 0) {
      char *full_buf;
      size_t pos;

      total_len += 1; /* Double-NUL termination */
      if(!pszNameString || !cchNameString) {
        GENERAL_NAMES_free(sans);
        return (DWORD)total_len;
      }

      full_buf = malloc(total_len);
      if(!full_buf) {
        GENERAL_NAMES_free(sans);
        return 0;
      }

      pos = 0;
      for(j = 0; j < sn; j++) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, j);
        if(gn && gn->type == GEN_DNS) {
          const char *dns = (const char *)ASN1_STRING_get0_data(gn->d.dNSName);
          int dns_len = ASN1_STRING_length(gn->d.dNSName);
          if(dns && dns_len > 0) {
            memcpy(full_buf + pos, dns, (size_t)dns_len);
            pos += (size_t)dns_len;
            full_buf[pos++] = '\0';
          }
        }
      }
      full_buf[pos++] = '\0';
      GENERAL_NAMES_free(sans);

      if(cchNameString < (DWORD)total_len) {
        memcpy(pszNameString, full_buf, (size_t)cchNameString - 1);
        pszNameString[cchNameString - 1] = '\0';
        free(full_buf);
        return cchNameString;
      }

      memcpy(pszNameString, full_buf, total_len);
      free(full_buf);
      return (DWORD)total_len;
    }

    if(sans)
      GENERAL_NAMES_free(sans);

    /* Fallback to Common Name (CN) */
    {
      size_t cn_len = 0;
      char *cn = get_cert_cn(x509, &cn_len);
      if(cn) {
        total_len = cn_len + 2; /* cn + '\0' + '\0' */
        if(!pszNameString || !cchNameString) {
          free(cn);
          return (DWORD)total_len;
        }

        if(cchNameString < (DWORD)total_len) {
          memcpy(pszNameString, cn, (size_t)cchNameString - 1);
          pszNameString[cchNameString - 1] = '\0';
          free(cn);
          return cchNameString;
        }

        memcpy(pszNameString, cn, cn_len);
        pszNameString[cn_len] = '\0';
        pszNameString[cn_len + 1] = '\0';
        free(cn);
        return (DWORD)total_len;
      }
    }

    /* Neither DNS SAN nor CN exists */
    if(!pszNameString || !cchNameString)
      return 1;
    pszNameString[0] = '\0';
    return 1;
  }
  else {
    char *single_name = NULL;
    size_t single_len = 0;

    if(dwType == CERT_NAME_DNS_TYPE) {
      GENERAL_NAMES *sans = (GENERAL_NAMES *)
        X509_get_ext_d2i(x509, NID_subject_alt_name, NULL, NULL);
      if(sans) {
        int sn = sk_GENERAL_NAME_num(sans);
        int j;
        for(j = 0; j < sn; j++) {
          GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, j);
          if(gn && gn->type == GEN_DNS) {
            const char *dns = (const char *)
              ASN1_STRING_get0_data(gn->d.dNSName);
            int dns_len = ASN1_STRING_length(gn->d.dNSName);
            if(dns) {
              if(dns_len < 0 || memchr(dns, '\0', (size_t)dns_len)) {
                GENERAL_NAMES_free(sans);
                return 0;
              }
              if(dns_len > 0) {
                single_name = malloc((size_t)dns_len + 1);
                if(single_name) {
                  memcpy(single_name, dns, (size_t)dns_len);
                  single_name[dns_len] = '\0';
                  single_len = (size_t)dns_len;
                }
                break;
              }
            }
          }
        }
        GENERAL_NAMES_free(sans);
      }
    }

    if(!single_name) {
      single_name = get_cert_cn(x509, &single_len);
    }

    if(single_name) {
      size_t needed = single_len + 1;
      if(!pszNameString || !cchNameString) {
        free(single_name);
        return (DWORD)needed;
      }

      if(cchNameString < (DWORD)needed) {
        memcpy(pszNameString, single_name, (size_t)cchNameString - 1);
        pszNameString[cchNameString - 1] = '\0';
        free(single_name);
        return cchNameString;
      }

      memcpy(pszNameString, single_name, needed);
      free(single_name);
      return (DWORD)needed;
    }

    /* No name found */
    if(!pszNameString || !cchNameString)
      return 1;
    pszNameString[0] = '\0';
    return 1;
  }
}

DWORD WINAPI CertGetNameStringW(PCCERT_CONTEXT pCertContext, DWORD dwType,
                                DWORD dwFlags, void *pvTypePara,
                                LPWSTR pszNameString, DWORD cchNameString)
{
  DWORD alen;
  char *abuf;
  DWORD i;

  alen = CertGetNameStringA(pCertContext, dwType, dwFlags, pvTypePara,
                            NULL, 0);
  if(!alen)
    return 0;

  if(!pszNameString || !cchNameString)
    return alen;

  abuf = malloc(alen);
  if(!abuf)
    return 0;

  CertGetNameStringA(pCertContext, dwType, dwFlags, pvTypePara, abuf, alen);

  if(cchNameString < alen)
    alen = cchNameString;

  for(i = 0; i < alen; i++)
    pszNameString[i] = (WCHAR)(unsigned char)abuf[i];
  pszNameString[alen - 1] = (WCHAR)0;

  free(abuf);
  return alen;
}

PCERT_EXTENSION WINAPI CertFindExtension(LPCSTR pszObjId, DWORD cExtensions,
                                         CERT_EXTENSION *rgExtensions)
{
  DWORD i;
  if(!pszObjId || !rgExtensions)
    return NULL;

  for(i = 0; i < cExtensions; i++) {
    if(rgExtensions[i].pszObjId &&
       !strcmp(rgExtensions[i].pszObjId, pszObjId))
      return &rgExtensions[i];
  }
  return NULL;
}

BOOL WINAPI CryptDecodeObjectEx(DWORD dwCertEncodingType,
                                LPCSTR lpszStructType,
                                const BYTE *pbEncoded, DWORD cbEncoded,
                                DWORD dwFlags, PCRYPT_DECODE_PARA pDecodePara,
                                void *pvStructInfo, DWORD *pcbStructInfo)
{
  GENERAL_NAMES *gnames;
  const unsigned char *p;
  int sn;
  int i;
  size_t info_sz;
  size_t str_bytes;
  CERT_ALT_NAME_INFO *info;
  CERT_ALT_NAME_ENTRY *entries;
  BYTE *extra;
  size_t extra_offset;
  (void)dwCertEncodingType;
  (void)pDecodePara;

  if(!pbEncoded || !cbEncoded || !pcbStructInfo) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  if(!lpszStructType ||
     strcmp(lpszStructType, szOID_SUBJECT_ALT_NAME2)) {
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
  }

  p = pbEncoded;
  gnames = d2i_GENERAL_NAMES(NULL, &p, (long)cbEncoded);
  if(!gnames) {
    const unsigned char *raw = pbEncoded;
    ASN1_OCTET_STRING *os = d2i_ASN1_OCTET_STRING(NULL, &raw,
                                                  (long)cbEncoded);
    if(os) {
      const unsigned char *inner = ASN1_STRING_get0_data(os);
      int inner_len = ASN1_STRING_length(os);
      gnames = d2i_GENERAL_NAMES(NULL, &inner, (long)inner_len);
      ASN1_OCTET_STRING_free(os);
    }
    if(!gnames) {
      SetLastError(ERROR_INVALID_DATA);
      return FALSE;
    }
  }

  sn = sk_GENERAL_NAME_num(gnames);
  str_bytes = 0;

  for(i = 0; i < sn; i++) {
    GENERAL_NAME *gn = sk_GENERAL_NAME_value(gnames, i);
    if(!gn)
      continue;
    if(gn->type == GEN_DNS) {
      int dlen = ASN1_STRING_length(gn->d.dNSName);
      str_bytes += (size_t)(dlen + 1) * sizeof(WCHAR);
    }
    else if(gn->type == GEN_IPADD) {
      int ilen = ASN1_STRING_length(gn->d.ip);
      str_bytes += (size_t)ilen;
    }
  }

  info_sz = sizeof(CERT_ALT_NAME_INFO) +
    (size_t)sn * sizeof(CERT_ALT_NAME_ENTRY) +
    str_bytes;

  if(!(dwFlags & CRYPT_DECODE_ALLOC_FLAG)) {
    if(!pvStructInfo) {
      *pcbStructInfo = (DWORD)info_sz;
      GENERAL_NAMES_free(gnames);
      return TRUE;
    }
    if(*pcbStructInfo < (DWORD)info_sz) {
      *pcbStructInfo = (DWORD)info_sz;
      GENERAL_NAMES_free(gnames);
      SetLastError(ERROR_INSUFFICIENT_BUFFER);
      return FALSE;
    }
    info = (CERT_ALT_NAME_INFO *)pvStructInfo;
  }
  else {
    info = (CERT_ALT_NAME_INFO *)LocalAlloc(LMEM_ZEROINIT, info_sz);
    if(!info) {
      GENERAL_NAMES_free(gnames);
      SetLastError(ERROR_NOT_ENOUGH_MEMORY);
      return FALSE;
    }
    *(void **)pvStructInfo = info;
  }

  memset(info, 0, info_sz);
  entries = (CERT_ALT_NAME_ENTRY *)((BYTE *)info +
                                    sizeof(CERT_ALT_NAME_INFO));
  extra = (BYTE *)entries + (size_t)sn * sizeof(CERT_ALT_NAME_ENTRY);
  extra_offset = 0;

  info->cAltEntry = (DWORD)sn;
  info->rgAltEntry = entries;

  for(i = 0; i < sn; i++) {
    GENERAL_NAME *gn = sk_GENERAL_NAME_value(gnames, i);
    entries[i].dwAltNameChoice = 0;

    if(!gn)
      continue;

    if(gn->type == GEN_DNS) {
      const unsigned char *dns_data = ASN1_STRING_get0_data(gn->d.dNSName);
      int dns_len = ASN1_STRING_length(gn->d.dNSName);
      WCHAR *wdns = (WCHAR *)(extra + extra_offset);
      int j;
      for(j = 0; j < dns_len; j++)
        wdns[j] = (WCHAR)(unsigned char)dns_data[j];
      wdns[dns_len] = (WCHAR)0;
      entries[i].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
      entries[i].pwszDNSName = wdns;
      extra_offset += (size_t)(dns_len + 1) * sizeof(WCHAR);
    }
    else if(gn->type == GEN_IPADD) {
      const unsigned char *ip_data = ASN1_STRING_get0_data(gn->d.ip);
      int ip_len = ASN1_STRING_length(gn->d.ip);
      BYTE *ip_buf = extra + extra_offset;
      memcpy(ip_buf, ip_data, (size_t)ip_len);
      entries[i].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
      entries[i].IPAddress.pbData = ip_buf;
      entries[i].IPAddress.cbData = (DWORD)ip_len;
      extra_offset += (size_t)ip_len;
    }
  }

  *pcbStructInfo = (DWORD)info_sz;
  GENERAL_NAMES_free(gnames);
  return TRUE;
}
