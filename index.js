// Experimental MEGA public-file resolver. No integrity verification yet.
function b64(s) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let out = [], acc = 0, bits = 0;
  for (const c of s.replace(/=+$/, "")) {
    const n = chars.indexOf(c);
    if (n < 0) throw new Error("Invalid base64url");
    acc = (acc << 6) | n; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >>> bits) & 255); }
  }
  return new Uint8Array(out);
}
function mul(a,b) {
  let r=0;
  while(b) { if(b&1) r^=a; a=((a<<1)^((a&128)?0x11b:0))&255; b>>=1; }
  return r;
}
function rot(x,n) { return ((x<<n)|(x>>>(8-n)))&255; }
const S=new Uint8Array(256), IS=new Uint8Array(256);
for(let x=0;x<256;x++) {
  let y=0;
  if(x) { y=1; for(let i=0;i<254;i++) y=mul(y,x); }
  const v=y^rot(y,1)^rot(y,2)^rot(y,3)^rot(y,4)^99;
  S[x]=v; IS[v]=x;
}
function expand(key) {
  const w=new Uint8Array(176); w.set(key);
  let p=16, rc=1;
  while(p<176) {
    let t=Array.from(w.slice(p-4,p));
    if(p%16===0) {
      t=[S[t[1]]^rc,S[t[2]],S[t[3]],S[t[0]]]; rc=mul(rc,2);
    }
    for(let j=0;j<4;j++,p++) w[p]=w[p-16]^t[j];
  }
  return w;
}
function add(s,w,r) { for(let i=0;i<16;i++) s[i]^=w[r*16+i]; }
function shift(s,inv) {
  const t=s.slice();
  for(let r=0;r<4;r++) for(let c=0;c<4;c++)
    s[4*c+r]=t[4*((c+(inv?4-r:r))%4)+r];
}
const M2=new Uint8Array(256), M3=new Uint8Array(256);
for(let i=0;i<256;i++) { M2[i]=mul(i,2); M3[i]=M2[i]^i; }
function mix(s,inv) {
  for(let c=0;c<4;c++) {
    const i=4*c,a=s[i],b=s[i+1],d=s[i+2],e=s[i+3];
    if(inv) {
      s[i]=mul(a,14)^mul(b,11)^mul(d,13)^mul(e,9);
      s[i+1]=mul(a,9)^mul(b,14)^mul(d,11)^mul(e,13);
      s[i+2]=mul(a,13)^mul(b,9)^mul(d,14)^mul(e,11);
      s[i+3]=mul(a,11)^mul(b,13)^mul(d,9)^mul(e,14);
    } else {
      s[i]=M2[a]^M3[b]^d^e;
      s[i+1]=a^M2[b]^M3[d]^e;
      s[i+2]=a^b^M2[d]^M3[e];
      s[i+3]=M3[a]^b^d^M2[e];
    }
  }
}
// Word-oriented AES encryption for CTR keystream generation.
const T0=new Uint32Array(256), T1=new Uint32Array(256), T2=new Uint32Array(256), T3=new Uint32Array(256);
for(let i=0;i<256;i++) {
  const a=S[i], b=M2[a], c=M3[a];
  const t=((b<<24)|(a<<16)|(a<<8)|c)>>>0;
  T0[i]=t; T1[i]=(t>>>8)|(t<<24); T2[i]=(t>>>16)|(t<<16); T3[i]=(t>>>24)|(t<<8);
}
function word(a,i) { return ((a[i]<<24)|(a[i+1]<<16)|(a[i+2]<<8)|a[i+3])>>>0; }
function encryptFast(block,w,out=new Uint8Array(16)) {
  let a=word(block,0)^word(w,0), b=word(block,4)^word(w,4),
      c=word(block,8)^word(w,8), d=word(block,12)^word(w,12);
  for(let r=1;r<10;r++) {
    const k=r*16;
    const x=T0[a>>>24]^T1[(b>>>16)&255]^T2[(c>>>8)&255]^T3[d&255]^word(w,k);
    const y=T0[b>>>24]^T1[(c>>>16)&255]^T2[(d>>>8)&255]^T3[a&255]^word(w,k+4);
    const z=T0[c>>>24]^T1[(d>>>16)&255]^T2[(a>>>8)&255]^T3[b&255]^word(w,k+8);
    const q=T0[d>>>24]^T1[(a>>>16)&255]^T2[(b>>>8)&255]^T3[c&255]^word(w,k+12);
    a=x; b=y; c=z; d=q;
  }
  const v=[a,b,c,d];
  for(let i=0;i<4;i++) {
    const x=((S[v[i]>>>24]<<24)|(S[(v[(i+1)&3]>>>16)&255]<<16)|(S[(v[(i+2)&3]>>>8)&255]<<8)|S[v[(i+3)&3]&255])^word(w,160+i*4);
    out[i*4]=x>>>24; out[i*4+1]=x>>>16; out[i*4+2]=x>>>8; out[i*4+3]=x;
  }
  return out;
}
function aes(block,w,inv) {
  if(!inv) return encryptFast(block,w);
  const s=block.slice();
  if(inv) {
    add(s,w,10);
    for(let r=9;r>=0;r--) {
      shift(s,true); for(let i=0;i<16;i++) s[i]=IS[s[i]];
      add(s,w,r); if(r) mix(s,true);
    }
  } else {
    add(s,w,0);
    for(let r=1;r<=10;r++) {
      for(let i=0;i<16;i++) s[i]=S[s[i]];
      shift(s,false); if(r<10) mix(s,false); add(s,w,r);
    }
  }
  return s;
}
function utf8(bytes) {
  let s="";
  for(const b of bytes) s+="%"+b.toString(16).padStart(2,"0");
  return decodeURIComponent(s);
}
function attributes(encoded,w) {
  const b=b64(encoded); let prev=new Uint8Array(16), out=[];
  if(b.length%16) throw new Error("Invalid attributes");
  for(let i=0;i<b.length;i+=16) {
    const block=b.slice(i,i+16), plain=aes(block,w,true);
    for(let j=0;j<16;j++) out.push(plain[j]^prev[j]);
    prev=block;
  }
  while(out.length && out[out.length-1]===0) out.pop();
  const str=utf8(out);
  if(!str.startsWith("MEGA")) throw new Error("Invalid MEGA key");
  return JSON.parse(str.slice(4));
}
function counter(iv,block) {
  const c=iv.slice();
  for(let i=15;i>=8 && block;i--) {
    const n=c[i]+(block%256); c[i]=n&255;
    block=Math.floor(block/256)+(n>>>8);
  }
  return c;
}
// Reuse the counter and keystream buffers instead of allocating per AES block.
function decryptStream(body,w,iv,offset,key) {
  const reader=body.getReader();
  const subtle=typeof crypto!=="undefined" && crypto.subtle;
  let nativeKey=null;
  if(subtle) {
    try { nativeKey=subtle.importKey("raw",key,{name:"AES-CTR"},false,["decrypt"]).catch(()=>null); }
    catch(e) {}
  }
  const ctr=counter(iv,Math.floor(offset/16)), mask=new Uint8Array(16);
  let used=offset%16, pos=offset, ready=false;
  function nextMask() {
    encryptFast(ctr,w,mask);
    for(let i=15;i>=8;i--) { ctr[i]=(ctr[i]+1)&255; if(ctr[i]) break; }
    ready=true;
  }
  return new ReadableStream({
    async pull(controller) {
      const part=await reader.read();
      if(part.done) { controller.close(); return; }
      const input=part.value;
      const nk=nativeKey && await nativeKey;
      if(nk) {
        const skip=pos%16, padded=new Uint8Array(skip+input.length);
        padded.set(input,skip);
        try {
          const result=await subtle.decrypt({name:"AES-CTR",counter:counter(iv,Math.floor(pos/16)),length:64},nk,padded);
          pos+=input.length;
          controller.enqueue(new Uint8Array(result,skip));
          return;
        } catch(e) {
          nativeKey=null;
          ctr.set(counter(iv,Math.floor(pos/16)));
          used=pos%16; ready=false;
        }
      }
      const output=new Uint8Array(input.length);
      let i=0;
      while(i<input.length) {
        if(!ready || used===16) { nextMask(); if(used===16) used=0; }
        const n=Math.min(16-used,input.length-i);
        for(let j=0;j<n;j++) output[i+j]=input[i+j]^mask[used+j];
        i+=n; used+=n;
      }
      pos+=input.length;
      controller.enqueue(output);
    },
    cancel(reason) { return reader.cancel(reason); }
  });
}
function parseLink(url) {
  let m=url.match(/^https:\/\/(?:mega\.nz|mega\.co\.nz)\/file\/([\w-]+)#([\w-]+)(?:\?.*)?$/);
  if(!m) m=url.match(/^https:\/\/(?:mega\.nz|mega\.co\.nz)\/#!([\w-]+)!([\w-]+)$/);
  if(!m) throw new Error("Only public MEGA file links are supported");
  const raw=b64(m[2]);
  if(raw.length!==32) throw new Error("Invalid MEGA file key");
  const key=new Uint8Array(16), iv=new Uint8Array(16);
  for(let i=0;i<16;i++) key[i]=raw[i]^raw[i+16];
  iv.set(raw.slice(16,24));
  return {id:m[1],w:expand(key),iv,key};
}
gopeed.events.onResolve(async function(ctx) {
  const f=parseLink(ctx.req.rawUrl || ctx.req.url);
  const response=await fetch("https://g.api.mega.co.nz/cs?id="+Date.now(),{
    method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify([{a:"g",g:1,p:f.id}])
  });
  if(!response.ok) throw new Error("MEGA API HTTP "+response.status);
  const data=(await response.json())[0];
  if(!data || typeof data!=="object" || !data.g || !data.at)
    throw new Error("MEGA API error: "+JSON.stringify(data));
  const attr=attributes(data.at,f.w);
  const name=String(attr.n||f.id).replace(/[\\/\x00-\x1f]/g,"_");
  const size=Number(data.s);
  if(!Number.isSafeInteger(size)||size<0) throw new Error("Invalid file size");
  const open=async function({offset=0,end=-1}={}) {
    offset=Number(offset)||0;
    end=Number(end);
    if(!Number.isSafeInteger(offset)||offset<0||offset>size) throw new Error("Invalid offset");
    const headers={};
    const ranged=offset>0 || end>=0;
    if(ranged) headers.Range="bytes="+offset+"-"+(end>=0?end:"");
    const r=await fetch(data.g,{headers:headers});
    if(r.status!==(ranged?206:200)||!r.body) throw new Error("MEGA download HTTP "+r.status);
    return decryptStream(r.body,f.w,f.iv,offset,f.key);
  };
  const url=await gopeed.runtime.blob.createObjectURL(open,{size:size,range:true});
  ctx.res={name:name,range:true,files:[{name:name,size:size,req:{url:url}}]};
});
