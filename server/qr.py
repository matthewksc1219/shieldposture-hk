"""Minimal QR encoder (byte mode, ECC level M, versions 1-6, fixed mask 0).
Zero dependency, written for ShieldPosture HK intranet URL sharing.
Fixed mask is valid QR; format bits declare the mask. Capacity ~106 bytes."""
ECC_PER_BLOCK=[-1,10,16,26,18,24,16]
NUM_BLOCKS=[-1,1,1,1,2,2,4]
ALIGN=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34]]
def _raw_modules(ver):
    result=(16*ver+128)*ver+64
    if ver>=2:
        num_align=ver//7+2
        result-=(25*num_align-10)*num_align-55
        if ver>=7: result-=36
    return result
def _data_codewords(ver):
    return _raw_modules(ver)//8 - ECC_PER_BLOCK[ver]*NUM_BLOCKS[ver]
def _rs_divisor(deg):
    result=[0]*(deg-1)+[1]; root=1
    for _ in range(deg):
        for i in range(len(result)):
            result[i]=_gf_mul(result[i],root)
            if i+1<len(result): result[i]^=result[i+1]
        root=_gf_mul(root,0x02)
    return result
def _gf_mul(x,y):
    z=0
    for i in range(7,-1,-1):
        z=(z<<1)^((z>>7)*0x11D)
        if (y>>i)&1: z^=x
    return z
def _rs_remainder(data,div):
    result=[0]*len(div)
    for b in data:
        factor=b^result.pop(0); result.append(0)
        for i in range(len(div)): result[i]^=_gf_mul(div[i],factor)
    return result
def encode(text):
    data=text.encode('utf-8')
    ver=None
    for v in range(1,7):
        cap=_data_codewords(v)*8
        if 4+8+len(data)*8<=cap: ver=v; break
    if ver is None: raise ValueError('text too long for QR v6-M')
    bits=[]
    def put(val,n):
        for i in range(n-1,-1,-1): bits.append((val>>i)&1)
    put(0b0100,4); put(len(data),8)
    for b in data: put(b,8)
    cap=_data_codewords(ver)*8
    put(0,min(4,cap-len(bits)))
    while len(bits)%8: bits.append(0)
    pad=[0xEC,0x11]; i=0
    while len(bits)<cap: put(pad[i%2],8); i+=1
    codewords=[int(''.join(map(str,bits[i:i+8])),2) for i in range(0,len(bits),8)]
    # split blocks + ECC + interleave
    num_blocks=NUM_BLOCKS[ver]; ecc_len=ECC_PER_BLOCK[ver]
    total_cw=_raw_modules(ver)//8
    short_block_len=total_cw//num_blocks
    long_blocks=total_cw%num_blocks
    blocks=[]; k=0; div=_rs_divisor(ecc_len)
    for i in range(num_blocks):
        dat_len=short_block_len-ecc_len+(1 if i>=num_blocks-long_blocks else 0)
        block=codewords[k:k+dat_len]; k+=dat_len
        blocks.append(block+_rs_remainder(block,div))
    result=[]
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i<len(b): result.append(b[i])
    return _draw(ver,result)
def _draw(ver,codewords):
    size=ver*4+17
    mod=[[None]*size for _ in range(size)]
    def setf(x,y,v):
        if 0<=x<size and 0<=y<size: mod[y][x]=v
    # timing
    for i in range(size):
        setf(6,i,i%2==0); setf(i,6,i%2==0)
    def finder(x,y):
        for dy in range(-4,5):
            for dx in range(-4,5):
                xx,yy=x+dx,y+dy
                if 0<=xx<size and 0<=yy<size:
                    d=max(abs(dx),abs(dy))
                    mod[yy][xx]=(d!=2 and d!=4)
    finder(3,3); finder(size-4,3); finder(3,size-4)
    # alignment
    centers=ALIGN[ver]
    for cy in centers:
        for cx in centers:
            if (cx==centers[0] and cy==centers[0]) or (cx==centers[0] and cy==centers[-1]) or (cx==centers[-1] and cy==centers[0]): continue
            for dy in range(-2,3):
                for dx in range(-2,3):
                    mod[cy+dy][cx+dx]=(max(abs(dx),abs(dy))!=1)
    # reserve format areas (fill later)
    for i in range(6): setf(8,i,False); setf(i,8,False)
    setf(8,7,False); setf(8,8,False); setf(7,8,False)
    for i in range(8): setf(size-1-i,8,False); setf(8,size-1-i,False)
    setf(8,size-8,True)  # dark module
    # data placement zigzag, mask 0: flip if (x+y)%2==0
    bits=[]
    for b in codewords:
        for i in range(7,-1,-1): bits.append((b>>i)&1)
    idx=0; right=size-1
    while right>=1:
        if right==6: right=5
        for vert in range(size):
            for j in range(2):
                x=right-j
                upward=((right+1)//2)%2==0
                y=vert if upward else size-1-vert
                if mod[y][x] is None:
                    bit=bits[idx] if idx<len(bits) else 0; idx+=1
                    if (x+y)%2==0: bit^=1
                    mod[y][x]=bool(bit)
        right-=2
    # format bits: ECC M format bits = 0b00, mask 0
    data_fmt=0
    rem=data_fmt
    for _ in range(10): rem=(rem<<1)^((rem>>9)*0x537)
    fmt=((data_fmt<<10)|rem)^0x5412
    def getbit(v,i): return ((v>>i)&1)!=0
    for i in range(6): setf(8,i,getbit(fmt,i))
    setf(8,7,getbit(fmt,6)); setf(8,8,getbit(fmt,7)); setf(7,8,getbit(fmt,8))
    for i in range(9,15): setf(14-i,8,getbit(fmt,i))
    for i in range(8): setf(size-1-i,8,getbit(fmt,i))
    for i in range(8,15): setf(8,size-15+i,getbit(fmt,i))
    setf(8,size-8,True)
    return mod
def to_svg(text,scale=8,border=4):
    mod=encode(text); size=len(mod); dim=(size+border*2)*scale
    rects=[]
    for y,row in enumerate(mod):
        for x,v in enumerate(row):
            if v: rects.append(f'<rect x="{(x+border)*scale}" y="{(y+border)*scale}" width="{scale}" height="{scale}"/>')
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" viewBox="0 0 {dim} {dim}"><rect width="{dim}" height="{dim}" fill="#fff"/><g fill="#000">{"".join(rects)}</g></svg>'
