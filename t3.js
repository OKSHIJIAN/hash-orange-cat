const fs = require('fs');
const d = fs.readFileSync(process.env.USERPROFILE + '/Desktop/04-95-E6-DB-3C-A1_handshake.cap');
const data = new Uint8Array(d);

const foundEAPOL = [];
let foundSSID = null;
let foundAPMac = null;

// Phase 1: Radiotap scan
for (let i = 0; i < data.length - 40; i++) {
  if (data[i] !== 0x00 || data[i + 1] !== 0x00) continue;
  const rtLen = (data[i + 2] << 8) | data[i + 3];
  if (rtLen < 4 || rtLen > 512 || i + rtLen + 30 > data.length) continue;
  const dot11Off = i + rtLen;
  const fc = data[dot11Off];
  const fcType = (fc >> 2) & 3;
  const fcSubtype = (fc >> 4) & 0xF;
  if (fcType > 3) continue;
  
  if (fcType === 0 && fcSubtype === 8 && !foundSSID) {
    foundAPMac = Array.from(data.slice(dot11Off + 16, dot11Off + 22)).map(x => x.toString(16).padStart(2, '0')).join(':');
    let j = dot11Off + 36;
    while (j + 2 < data.length && j < dot11Off + 400) {
      const tlen = data[j + 1];
      if (tlen === 0 || j + 2 + tlen > data.length) { j += 2; continue; }
      if (data[j] === 0) { foundSSID = new TextDecoder().decode(data.slice(j + 2, j + 2 + tlen)); break; }
      j += 2 + tlen;
    }
  }
  
  if (fcType === 2) {
    const hasQoS = (fcSubtype & 8) !== 0;
    const llcOff = dot11Off + 24 + (hasQoS ? 2 : 0);
    if (llcOff + 8 <= data.length && data[llcOff] === 0xAA && data[llcOff + 1] === 0xAA && data[llcOff + 2] === 0x03) {
      if (((data[llcOff + 6] << 8) | data[llcOff + 7]) === 0x888E) {
        const ki = (data[llcOff + 8 + 5] << 8) | data[llcOff + 8 + 6];
        foundEAPOL.push({ type: 'RT-' + (((ki >> 4) & 3) || '?'), keyInfo: ki });
      }
    }
  }
}

// Phase 2: Raw SNAP+EAPOL scan
const SNAP = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];
for (let i = 0; i < data.length - 20; i++) {
  let match = true;
  for (let k = 0; k < SNAP.length; k++) { if (data[i + k] !== SNAP[k]) { match = false; break; } }
  if (match) {
    const eo = i + 8;
    if (eo + 8 <= data.length) {
      const ki = (data[eo + 5] << 8) | data[eo + 6];
      const hn = (ki >> 4) & 3;
      const msg = hn === 1 ? 'M1' : hn === 2 ? 'M2' : hn === 3 ? 'M3' : 'M4';
      const dup = foundEAPOL.some(f => f.keyInfo === ki);
      if (!dup) foundEAPOL.push({ type: 'RAW-' + msg, keyInfo: ki });
    }
    i += 20;
  }
}

console.log('SSID:', foundSSID);
console.log('MAC:', foundAPMac);
console.log('EAPOL:', foundEAPOL.length);
foundEAPOL.forEach(f => console.log('  ' + f.type + ' ki=0x' + f.keyInfo.toString(16)));
