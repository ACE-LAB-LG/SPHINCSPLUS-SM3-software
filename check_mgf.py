# SPDX-License-Identifier: BSD-3-Clause
# Validation: Copyright (c) 2026, Gang Liang, ACE-LAB, Shanghai University

"""Run with python check_mgf.py [path-to-gcc]."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

driver = r'''
#include "slh_dsa.h"
#include "slh_ctx.h"
#include "plat_local.h"
#include <stdio.h>
// Reproducible test inputs only.
static int rng(uint8_t *x, size_t len) {
    static unsigned counter;
    while (len--) *x++ = counter++;
    return 0;
}
int main(void) {
    // Compare to a one-bit rotation repeated independently of rol32.
    const uint32_t words[] = {0, 1, 0x80000000u, 0x79cc4519u, 0x7a879d8au, UINT32_MAX};
    for (size_t i=0; i<sizeof words / sizeof words[0]; i++) {
        uint32_t expected = words[i];
        for (unsigned n=0; n<=64; n++) {
            if (rol32(words[i], n) != expected) {
                fprintf(stderr, "rol32 mismatch: word %u, count %u\n", (unsigned)i, n);
                return 5;
            }
            expected = (expected << 1) | (expected >> 31);
        }
    }
    const slh_param_t *sets[] = {
        &slh_dsa_sm3_128f, &slh_dsa_sm3_128s, &slh_dsa_sm3_192f,
        &slh_dsa_sm3_192s, &slh_dsa_sm3_256f, &slh_dsa_sm3_256s};
    uint8_t pk[64], sk[128], sig[50000], msg[129], r[32], h[64];
    unsigned lengths[] = {0,1,31,32,55,56,63,64,65,129};
    for (unsigned j=0; j<sizeof msg; j++) msg[j]=j;
    for (unsigned i=0; i<6; i++) {
        const slh_param_t *p=sets[i];
        slh_ctx_t ctx={0};
        ctx.prm=p;
        for (unsigned j=0;j<p->n;j++) {
            r[j]=j; ctx.pk_seed[j]=32+j; ctx.pk_root[j]=64+j;
        }
        for (unsigned j=0;j<10;j++) {
            p->h_msg(&ctx,h,r,msg,lengths[j]);
            printf("H %s %u ",p->alg_id,lengths[j]);
            for (unsigned k=0;k<p->m;k++) printf("%02x",h[k]);
            puts("");
        }
        if (slh_keygen(pk,sk,rng,p) || slh_sig_sz(p)>sizeof sig) return 1;
        size_t size=slh_sign(sig,msg,sizeof msg,sk,rng,p);
        if (size!=slh_sig_sz(p) || !slh_verify(msg,sizeof msg,sig,pk,p)) return 2;
        msg[0]^=1;
        if (slh_verify(msg,sizeof msg,sig,pk,p)) return 3;
        msg[0]^=1;
        sig[0]^=1;
        if (slh_verify(msg,sizeof msg,sig,pk,p)) return 4;
        printf("PASS %s %u\n",p->alg_id,(unsigned)size);
        fflush(stdout);
    }
    return 0;
}
'''

def sm3(data):
    return hashlib.new("sm3", data).digest()

os.chdir(Path(__file__).resolve().parent)
gcc = sys.argv[1] if len(sys.argv)>1 else "gcc"
os.environ["PATH"] = str(Path(gcc).parent) + os.pathsep + os.environ["PATH"]
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"regression.exe"
    subprocess.run([gcc,"-O2","-std=c11","-I.","-x","c","-","slh_dsa.c",
                    "slh_sm3.c","sm3.c","-o",exe],input=driver,text=True,check=True)
    result = subprocess.run([exe],capture_output=True,text=True)
    counts = {}
    sizes = {"128f":(34,17088),"128s":(30,7856),"192f":(42,35664),
             "192s":(39,16224),"256f":(49,49856),"256s":(47,29792)}
    passed = set()
    for line in result.stdout.splitlines():
        if not line.startswith(("PASS ","H ")):
            continue
        tag,name,length,*digest = line.split()
        key = name[-4:].lower()
        m,siglen = sizes[key]
        if tag == "PASS":
            if int(length)!=siglen or counts.get(key)!=10:
                raise ValueError(line)
            print(line,"bytes; H_msg 10/10; valid accepted, modified message/signature rejected")
            passed.add(key)
            continue
        n = int(key[:3])//8
        r,seed,root = (bytes(range(x,x+n)) for x in (0,32,64))
        base = r+seed+sm3(r+seed+root+bytes(range(int(length))))
        ref = b"".join(sm3(base+i.to_bytes(4,"big")) for i in range(2))[:m]
        if digest != [ref.hex()]:
            raise ValueError((line,ref.hex()))
        counts[key] = counts.get(key,0)+1
    result.check_returncode()
    print("rol32: 6 words x 65 counts passed")
    if passed != set(sizes):
        raise ValueError(passed)
