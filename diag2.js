const fs = require('fs');
const d = fs.readFileSync(process.env.USERPROFILE + '/Desktop/04-95-E6-DB-3C-A1_handshake.cap');
const b = new Uint8Array(d);
const view = new DataView(d.buffer, d.byteOffset, d.byteLength);

let off = 24;
let pktNum = 0;

// Show first 5 packets details
while (off + 16 < b.length && pktNum < 10) {
  const inclLen = view.getUint32(off + 8, true);
  const origLen = view.getUint32(off + 12, true);
  
  if (inclLen < 10 || inclLen > 65535) break;
  
  const pktOff = off + 16;
  pktNum++;
  
  if (pktOff + inclLen > b.length) break;
  
  const rtVer = b[pktOff];
  const rtPad = b[pktOff + 1];
  const rtLen = (b[pktOff + 2] << 8) | b[pktOff + 3];
  
  console.log('Pkt#' + pktNum + ' offset=' + off + ' inclLen=' + inclLen + ' rtVer=' + rtVer + ' rtPad=' + rtPad + ' rtLen=' + rtLen);
  
  if (rtLen >= 4 && rtLen < 300 && pktOff + rtLen + 20 <= b.length) {
    const dot11Off = pktOff + rtLen;
    const fc = b[dot11Off];
    const fcType = (fc >> 2) & 3;
    const fcSubtype = (fc >> 4) & 0xF;
    console.log('  dot11Off=' + dot11Off + ' FC=0x' + fc.toString(16) + ' type=' + fcType + ' subtype=' + fcSubtype);
  }
  
  off += 16 + inclLen;
}

// Now find EAPOL packets (search all)
console.log('\n=== Finding EAPOL via raw scan ===');
let eapolCount = 0;
for (let i = 0; i < b.length - 20; i++) {
  // Find Radiotap header
  if (b[i] === 0x00 && b[i + 1] === 0x00) {
    const rtLen2 = (b[i + 2] << 8) | b[i + 3];
    if (rtLen2 >= 4 && rtLen2 < 256 && i + rtLen2 + 30 < b.length) {
      const dot11Off2 = i + rtLen2;
      const fc2 = b[dot11Off2];
      const fcType2 = (fc2 >> 2) & 3;
      
      if (fcType2 === 2) {
        const hasQoS = ((fc2 >> 4) & 0xF & 0x8) !== 0;
        const dot11Hdr = 24 + (hasQoS ? 2 : 0);
        const llcOff2 = dot11Off2 + dot11Hdr;
        
        if (llcOff2 + 8 < b.length) {
          if (b[llcOff2] === 0xAA && b[llcOff2 + 1] === 0xAA && b[llcOff2 + 2] === 0x03) {
            const ethType2 = (b[llcOff2 + 6] << 8) | b[llcOff2 + 7];
            if (ethType2 === 0x888E) {
              eapolCount++;
              const eo = llcOff2 + 8;
              const keyInfo = (b[eo + 5] << 8) | b[eo + 6];
              console.log('EAPOL at offset ' + i + ': keyInfo=0x' + keyInfo.toString(16));
              if (eapolCount >= 5) break;
            }
          }
        }
      }
    }
  }
}
console.log('EAPOL found:', eapolCount);

// Find Beacon frames
console.log('\n=== Finding Beacons via raw scan ===');
let beaconCount = 0;
for (let i = 0; i < b.length - 20; i++) {
  if (b[i] === 0x00 && b[i + 1] === 0x00) {
    const rtLen3 = (b[i + 2] << 8) | b[i + 3];
    if (rtLen3 >= 4 && rtLen3 < 256 && i + rtLen3 + 40 < b.length) {
      const dot11Off3 = i + rtLen3;
      const fc3 = b[dot11Off3];
      if (fc3 === 0x80) {
        beaconCount++;
        const tagOff = dot11Off3 + 36;
        let j = tagOff;
        while (j < i + 600 && j < b.length - 2) {
          const tid = b[j];
          const tlen = b[j + 1];
          if (tlen === 0) { j += 2; continue; }
          if (j + 2 + tlen > b.length) break;
          if (tid === 0) {
            const ssid = new TextDecoder().decode(b.slice(j + 2, j + 2 + tlen));
            console.log('Beacon #' + beaconCount + ' SSID: "' + ssid + '" at ' + i);
            break;
          }
          j += 2 + tlen;
          if (j > tagOff + 300) break;
        }
        if (beaconCount >= 3) break;
      }
    }
  }
}
console.log('Beacons found:', beaconCount);
