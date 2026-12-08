/*
 * X25519 (RFC 7748), from TweetNaCl version 20140427 by Daniel J. Bernstein,
 * Bernard van Gastel, Wesley Janssen, Tanja Lange, Peter Schwabe and Sjaak
 * Smetsers (https://tweetnacl.cr.yp.to), which is in the public domain.
 *
 * README.md in this directory says what was taken and what was changed. In
 * short: the function bodies below are upstream's, with one expression
 * rewritten in car25519 and the lines marked "bsig:" added. Upstream's short
 * names are kept in the bodies and mapped to prefixed ones by the #define
 * block, so the code can be compared with the original line by line.
 *
 * This file is not compiled on its own: ../bsig_xwing.c includes it, after
 * defining bsig_wipe().
 */

#define FOR(i,n) for (i = 0;i < n;++i)
#define sv static void

#define u8 unsigned char
#define i64 long long
#define gf bsig_x25519_gf
#define _121665 bsig_x25519_121665
#define car25519 bsig_x25519_car25519
#define sel25519 bsig_x25519_sel25519
#define pack25519 bsig_x25519_pack25519
#define unpack25519 bsig_x25519_unpack25519
#define A bsig_x25519_A
#define Z bsig_x25519_Z
#define M bsig_x25519_M
#define S bsig_x25519_S
#define inv25519 bsig_x25519_inv25519
#define crypto_scalarmult bsig_x25519

typedef i64 gf[16];

static const gf
  _121665 = {0xDB41,1};

sv car25519(gf o)
{
  int i;
  i64 c;
  FOR(i,16) {
    o[i]+=(1LL<<16);
    c=o[i]>>16;
    o[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
    o[i]-=c*65536; /* bsig: upstream has c<<16, a left shift of a possibly negative value */
  }
}

sv sel25519(gf p,gf q,int b)
{
  i64 t,i,c=~(b-1);
  FOR(i,16) {
    t= c&(p[i]^q[i]);
    p[i]^=t;
    q[i]^=t;
  }
}

sv pack25519(u8 *o,const gf n)
{
  int i,j,b;
  gf m,t;
  FOR(i,16) t[i]=n[i];
  car25519(t);
  car25519(t);
  car25519(t);
  FOR(j,2) {
    m[0]=t[0]-0xffed;
    for(i=1;i<15;i++) {
      m[i]=t[i]-0xffff-((m[i-1]>>16)&1);
      m[i-1]&=0xffff;
    }
    m[15]=t[15]-0x7fff-((m[14]>>16)&1);
    b=(m[15]>>16)&1;
    m[14]&=0xffff;
    sel25519(t,m,1-b);
  }
  FOR(i,16) {
    o[2*i]=t[i]&0xff;
    o[2*i+1]=t[i]>>8;
  }
  bsig_wipe(m,sizeof m); /* bsig: */
  bsig_wipe(t,sizeof t); /* bsig: */
}

sv unpack25519(gf o, const u8 *n)
{
  int i;
  FOR(i,16) o[i]=n[2*i]+((i64)n[2*i+1]<<8);
  o[15]&=0x7fff;
}

sv A(gf o,const gf a,const gf b)
{
  int i;
  FOR(i,16) o[i]=a[i]+b[i];
}

sv Z(gf o,const gf a,const gf b)
{
  int i;
  FOR(i,16) o[i]=a[i]-b[i];
}

sv M(gf o,const gf a,const gf b)
{
  i64 i,j,t[31];
  FOR(i,31) t[i]=0;
  FOR(i,16) FOR(j,16) t[i+j]+=a[i]*b[j];
  FOR(i,15) t[i]+=38*t[i+16];
  FOR(i,16) o[i]=t[i];
  car25519(o);
  car25519(o);
  bsig_wipe(t,sizeof t); /* bsig: */
}

sv S(gf o,const gf a)
{
  M(o,a,a);
}

sv inv25519(gf o,const gf i)
{
  gf c;
  int a;
  FOR(a,16) c[a]=i[a];
  for(a=253;a>=0;a--) {
    S(c,c);
    if(a!=2&&a!=4) M(c,c,i);
  }
  FOR(a,16) o[a]=c[a];
  bsig_wipe(c,sizeof c); /* bsig: */
}

static int crypto_scalarmult(u8 *q,const u8 *n,const u8 *p) /* bsig: static */
{
  u8 z[32];
  i64 x[80],r,i;
  gf a,b,c,d,e,f;
  FOR(i,31) z[i]=n[i];
  z[31]=(n[31]&127)|64;
  z[0]&=248;
  unpack25519(x,p);
  FOR(i,16) {
    b[i]=x[i];
    d[i]=a[i]=c[i]=0;
  }
  a[0]=d[0]=1;
  for(i=254;i>=0;--i) {
    r=(z[i>>3]>>(i&7))&1;
    sel25519(a,b,r);
    sel25519(c,d,r);
    A(e,a,c);
    Z(a,a,c);
    A(c,b,d);
    Z(b,b,d);
    S(d,e);
    S(f,a);
    M(a,c,a);
    M(c,b,e);
    A(e,a,c);
    Z(a,a,c);
    S(b,a);
    Z(c,d,f);
    M(a,c,_121665);
    A(a,a,d);
    M(c,c,a);
    M(a,d,f);
    M(d,b,x);
    S(b,e);
    sel25519(a,b,r);
    sel25519(c,d,r);
  }
  FOR(i,16) {
    x[i+16]=a[i];
    x[i+32]=c[i];
    x[i+48]=b[i];
    x[i+64]=d[i];
  }
  inv25519(x+32,x+32);
  M(x+16,x+16,x+32);
  pack25519(q,x+16);
  bsig_wipe(z,sizeof z); /* bsig: */
  bsig_wipe(x,sizeof x); /* bsig: */
  bsig_wipe(a,sizeof a); /* bsig: */
  bsig_wipe(b,sizeof b); /* bsig: */
  bsig_wipe(c,sizeof c); /* bsig: */
  bsig_wipe(d,sizeof d); /* bsig: */
  bsig_wipe(e,sizeof e); /* bsig: */
  bsig_wipe(f,sizeof f); /* bsig: */
  bsig_wipe(&r,sizeof r); /* bsig: */
  return 0;
}

#undef FOR
#undef sv
#undef u8
#undef i64
#undef gf
#undef _121665
#undef car25519
#undef sel25519
#undef pack25519
#undef unpack25519
#undef A
#undef Z
#undef M
#undef S
#undef inv25519
#undef crypto_scalarmult
