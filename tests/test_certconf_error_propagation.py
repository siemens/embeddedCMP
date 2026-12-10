#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile unchanged upstream certConf writer and macro with failing API stubs.

This isolates error propagation; it does not emulate real DER serialization,
cryptography, or the device runtime. All crypto and ASN.1 APIs are test doubles.
"""
from pathlib import Path
import re
import subprocess
import tempfile
base = Path(__file__).resolve().parents[1]
source = (base/'cmplib/cmpcl_write.c').read_text()
start = source.index('int cmpcl_CMPwrite_CertConfCont_der(')
end = source.index('\n\n/* **************************************************************** */', start)
function = source[start:end]
header = (base/'cmplib/cmpcl.h').read_text()
macro = re.search(r'#define CMPCL_ASN1_CHK_ADD[^\n]*\\\n[^\n]*\\\n[^\n]*', header).group()
preamble = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#define CMPCL_ERR_MEMORY_ALLOCATION -999
#define MBEDTLS_MD_MAX_SIZE 64
#define MBEDTLS_ASN1_CONSTRUCTED 32
#define MBEDTLS_ASN1_SEQUENCE 16
#define CMP_PKISTATUS_REJECTION 2
#define CMP_PKISTATUS_ACCEPTED 0
#define mbedtls_calloc calloc
#define mbedtls_free free
#define CMPERRV(...) ((void)0)
typedef struct { unsigned char *p; size_t len; } raw_buffer;
typedef struct { int sig_md; raw_buffer raw; } test_cert;
typedef struct { int new_cert_fail_info; int certReqId; test_cert *new_cert; } cmp_ctx;
static int fail_asn1 = 0, fail_digest = 0;
static int mbedtls_asn1_write_bitstring(unsigned char **p,unsigned char *s,unsigned char *b,size_t n) { return fail_asn1 ? -101 : 1; }
static int mbedtls_asn1_write_int(unsigned char **p,unsigned char *s,int v) { return fail_asn1 ? -101 : 1; }
static int mbedtls_asn1_write_len(unsigned char **p,unsigned char *s,size_t n) { return fail_asn1 ? -101 : 1; }
static int mbedtls_asn1_write_tag(unsigned char **p,unsigned char *s,int t) { return fail_asn1 ? -101 : 1; }
static int mbedtls_asn1_write_octet_string(unsigned char **p,unsigned char *s,unsigned char *b,size_t n) { return fail_asn1 ? -101 : 1; }
static void *mbedtls_md_info_from_type(int md) { return NULL; }
static int mbedtls_md(void *md,unsigned char *b,size_t n,unsigned char *out) { return fail_digest ? -202 : 0; }
static size_t mbedtls_md_get_size(void *md) { return 32; }
'''
main = r'''
int main(void) {
    unsigned char buf[64] = {0}, *p = buf+64;
    test_cert cert = {1, {buf, 10}};
    cmp_ctx ctx = {0, 0, &cert};
    int good = cmpcl_CMPwrite_CertConfCont_der(&p, buf, &ctx);
    fail_digest = 1;
    int bad_digest = cmpcl_CMPwrite_CertConfCont_der(&p, buf, &ctx);
    fail_digest = 0; fail_asn1 = 1;
    int bad_asn1 = cmpcl_CMPwrite_CertConfCont_der(&p, buf, &ctx);
    printf("success_control=%d; digest_API_error=-202 -> writer_return=%d; ASN1_API_error=-101 -> writer_return=%d\n", good, bad_digest, bad_asn1);
    if (!(good > 0 && bad_digest >= 0 && bad_asn1 >= 0)) return 1;
    puts("REPRODUCED: negative API errors are lost; writer returns nonnegative values.");
    return 0;
}
'''
main = main.replace('bad_digest >= 0 && bad_asn1 >= 0', 'bad_digest < 0 && bad_asn1 < 0').replace('REPRODUCED: negative API errors are lost; writer returns nonnegative values.', 'PASS: digest and ASN.1 errors retain their original negative values.')
with tempfile.TemporaryDirectory(prefix='cmp-error-test-') as directory:
    path = Path(directory)/'harness.c'
    path.write_text(preamble+'\n'+macro+'\n'+function+'\n'+main)
    binary = Path(directory)/'harness'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Wno-unused-parameter',str(path),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True)
