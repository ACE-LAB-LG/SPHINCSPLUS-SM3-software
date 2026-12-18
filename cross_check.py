# SPDX-License-Identifier: BSD-3-Clause
# Validation: Copyright (c) 2026, Gang Liang, ACE-LAB, Shanghai University

"""Independent SM3 internal-message test oracle. Test seeds only, never for real keys."""
import ctypes as ct
import hashlib
import hmac
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

# n, layers, XMSS height, FORS height, FORS trees
SETS = {"128f": (16,22,3,6,33), "192f": (24,22,3,8,33),
        "256f": (32,17,4,9,35), "128s": (16,7,9,12,14),
        "192s": (24,7,9,14,17), "256s": (32,8,8,14,22)}


def sm3(data):
    return hashlib.new("sm3", data).digest()


def digits(value):
    steps = [int(c,16) for c in value.hex()]
    return steps + [int(c,16) for c in "%03x" % sum(15-x for x in steps)]


class Reference:
    def __init__(self, key, public_seed):
        self.n, self.d, self.hp, self.a, self.k = SETS[key]
        self.pub = public_seed
        self.prefix = hashlib.new("sm3", public_seed.ljust(64, b"\0"))

    def node(self, data, layer, tree, kind, leaf=0, height=0, index=0):
        state = self.prefix.copy()
        state.update(struct.pack(">BQBIII", layer, tree, kind, leaf, height, index))
        state.update(data)
        return state.digest()[:self.n]

    def indices(self, pk, r, msg):
        base = r + self.pub + sm3(r + pk + msg)
        digest = b"".join(sm3(base + i.to_bytes(4,"big")) for i in range(2))
        bits = self.a*self.k
        width = (bits+7)//8
        f = int.from_bytes(digest[:width],"big") >> (8*width-bits)
        leaves = [(f >> (self.a*i)) % (1<<self.a) for i in reversed(range(self.k))]
        tb = (self.d-1)*self.hp
        end = width+(tb+7)//8
        tree = int.from_bytes(digest[width:end],"big") % (1<<tb)
        leaf = int.from_bytes(digest[end:end+(self.hp+7)//8],"big") % (1<<self.hp)
        return leaves, tree, leaf

    # Build complete levels bottom-up. FORS node indices span all k trees.
    def reduce(self, nodes, target, address, offset=0):
        path = []
        while len(nodes)>1:
            path.append(nodes[target^1])
            target //= 2
            offset //= 2
            nodes = [self.node(nodes[i]+nodes[i+1], *address, len(path), offset+i//2)
                     for i in range(0,len(nodes),2)]
        return nodes[0], b"".join(path)

    def xmss(self, seed, layer, tree, target=0, value=None):
        steps = digits(value) if value is not None else []
        signature, nodes = [], []
        for leaf in range(1<<self.hp):
            ends = []
            for chain in range(2*self.n+3):
                x = self.node(seed, layer, tree, 5, leaf, chain)
                for j in range(16):
                    if leaf==target and steps and j==steps[chain]:
                        signature.append(x)
                    if j<15:
                        x = self.node(x, layer, tree, 0, leaf, chain, j)
                ends.append(x)
            nodes.append(self.node(b"".join(ends), layer, tree, 1, leaf))
        root, path = self.reduce(nodes,target,(layer,tree,2,0))
        return root, b"".join(signature), path

    def generate(self, coins, msg):
        n = self.n
        seed = coins[:n]
        root = self.xmss(seed,self.d-1,0)[0]
        pk = self.pub+root
        r = hmac.digest(coins[n:2*n], coins[3*n:]+msg, "sm3")[:n]
        targets, tree, leaf = self.indices(pk,r,msg)
        parts = {"R":r}
        roots = []
        for t, target in enumerate(targets):
            offset = t<<self.a
            nodes = []
            for i in range(offset,offset+(1<<self.a)):
                sk = self.node(seed,0,tree,6,leaf,0,i)
                if i==offset+target:
                    parts[f"FORS-{t}"] = sk
                nodes.append(self.node(sk,0,tree,3,leaf,0,i))
            top, path = self.reduce(nodes,target,(0,tree,3,leaf),offset)
            parts[f"FORS-{t}"] += path
            roots.append(top)
        value = self.node(b"".join(roots),0,tree,4,leaf)
        for layer in range(self.d):
            value, wots, path = self.xmss(seed,layer,tree,leaf,value)
            parts[f"WOTS-{layer}"] = wots
            parts[f"AUTH-{layer}"] = path
            tree,leaf = divmod(tree,1<<self.hp)
        if value!=root:
            raise ValueError("reference root mismatch")
        return pk, coins[:2*n]+pk, parts

    def verify(self, pk, msg, sig):
        n = self.n
        if pk[:n]!=self.pub or len(sig)!=n*(1+self.k*(1+self.a)+self.d*(2*n+3+self.hp)):
            return False
        blocks = iter(sig[i:i+n] for i in range(0,len(sig),n))
        targets,tree,leaf = self.indices(pk,next(blocks),msg)

        def ascend(x, index, depth, address):
            for h in range(1,depth+1):
                sibling = next(blocks)
                pair = sibling+x if index%2 else x+sibling
                index //= 2
                x = self.node(pair,*address,h,index)
            return x

        roots = []
        for t, target in enumerate(targets):
            index = (t<<self.a)+target
            x = self.node(next(blocks),0,tree,3,leaf,0,index)
            roots.append(ascend(x,index,self.a,(0,tree,3,leaf)))
        value = self.node(b"".join(roots),0,tree,4,leaf)
        for layer in range(self.d):
            ends = []
            for chain, start in enumerate(digits(value)):
                x = next(blocks)
                for j in range(start,15):
                    x = self.node(x,layer,tree,0,leaf,chain,j)
                ends.append(x)
            x = self.node(b"".join(ends),layer,tree,1,leaf)
            value = ascend(x,leaf,self.hp,(layer,tree,2,0))
            tree,leaf = divmod(tree,1<<self.hp)
        return value==pk[n:]


DRIVER = r"""
#include "slh_dsa.h"
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>
static int rng(unsigned char *p, size_t n) {
    if (fread(p,1,n,stdin)!=n) exit(2);
    return 0;
}
int main(int argc, char **argv) {
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    const slh_param_t *sets[] = {&slh_dsa_sm3_128f,&slh_dsa_sm3_192f,&slh_dsa_sm3_256f,
                                &slh_dsa_sm3_128s,&slh_dsa_sm3_192s,&slh_dsa_sm3_256s};
    const slh_param_t *p = sets[atoi(argv[1])];
    unsigned char msg[129],pk[64],sk[128],sig[50000];
    size_t len=slh_sig_sz(p);
    if(len>sizeof sig) return 3;
    rng(msg,sizeof msg);
    if(slh_keygen(pk,sk,rng,p) || slh_sign(sig,msg,sizeof msg,sk,rng,p)!=len) return 4;
    fwrite(pk,1,slh_pk_sz(p),stdout);
    fwrite(sk,1,slh_sk_sz(p),stdout);
    fwrite(sig,1,len,stdout);
    rng(pk,slh_pk_sz(p));
    rng(sig,len);
    if(!slh_verify(msg,sizeof msg,sig,pk,p)) return 5;
    msg[0]^=1;
    if(slh_verify(msg,sizeof msg,sig,pk,p)) return 6;
    msg[0]^=1;
    pk[slh_pk_sz(p)-1]^=1;
    if(slh_verify(msg,sizeof msg,sig,pk,p)) return 7;
    pk[slh_pk_sz(p)-1]^=1;
    sig[len-1]^=1;
    return slh_verify(msg,sizeof msg,sig,pk,p) ? 8 : 0;
}
"""


def flip(x):
    return x[:-1]+bytes([x[-1]^1])


def check(exe, key):
    n = SETS[key][0]
    coins = bytes(range(4*n))
    msg = bytes(range(129))
    ref = Reference(key, coins[2*n:3*n])
    pk,sk,parts = ref.generate(coins,msg)
    sig = b"".join(parts.values())
    result = subprocess.run([exe,str(list(SETS).index(key))],input=msg+coins+pk+sig,
                            stdout=subprocess.PIPE)
    data = result.stdout
    offset = 0
    for label, expected in [("PK",pk),("SK",sk),*parts.items()]:
        actual = data[offset:offset+len(expected)]
        if expected!=actual:
            first = next((i for i,b in enumerate(actual) if expected[i]!=b),len(actual))
            raise ValueError((key,label,first,result.returncode))
        offset += len(expected)
    result.check_returncode()
    pub, signed = data[:2*n], data[6*n:]
    if not ref.verify(pub,msg,signed) or ref.verify(pub,flip(msg),signed) or        ref.verify(flip(pub),msg,signed) or ref.verify(pub,msg,flip(signed)):
        raise ValueError(key)
    print(key,"PASS",len(sig),hashlib.sha256(pk).hexdigest(),hashlib.sha256(sig).hexdigest(),flush=True)


if __name__=="__main__":
    os.chdir(Path(__file__).resolve().parent)
    gcc = sys.argv[1] if len(sys.argv)>1 else "gcc"
    os.environ["PATH"] = str(Path(gcc).parent)+os.pathsep+os.environ["PATH"]
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp)/"cross.exe"
        subprocess.run([gcc,"-O2","-std=c11","-I.","-x","c","-","slh_dsa.c",
                        "slh_sm3.c","sm3.c","-o",exe],input=DRIVER,text=True,check=True)
        for key in SETS:
            check(exe,key)

