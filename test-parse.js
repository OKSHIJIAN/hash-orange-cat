const fs = require('fs');
const path = process.env.USERPROFILE + '/Desktop/04-95-E6-DB-3C-A1_handshake.cap';
const d = fs.readFileSync(path);
const data = new Uint8Array(d);

const foundEAPOL = [];
let foundSSID = null;
let foundAPMac = null;

const tryParseDot11 = (i) => {
  if (data[i] === 0x00 && data[i + 1] === 0x00) {
    const rtLen = (data[i + 2] << 8) | data[i + 3];
    if (rtLen >= 4 && rtLen < 512 && i + rtLen + 30 <= data.length) {
      const fc = data[i + rtLen];
      const fcType = (fc >> 2) & 0x3;
      const fcSubtype = (fc >> 4) & 0xF;
      if (fcType <= 3) {
        return { fcType, fcSubtype, dot11Off: i + rtLen, hasRadiotap: true, rtLen };
      }
    }
  }
  const fc = data[i];
  const fcType = (fc >> 2) & 0x3;
  const fcSubtype = (fc >> 4) & 0xF;
  const fcVer = fc & 0x3;
  if (fcVer === 0 && fcType <= 3 && fcSubtype <= 15 && i + 30 <= data.length) {
    return { fcType, fcSubtype, dot11Off: i, hasRadiotap: false, rtLen: 0 };
  }
  return null;
};

for (let i = 0; i < data.length - 40; i++) {
  const frame = tryParseDot11(i);
  if (!frame) continue;

  const { fcType, fcSubtype, dot11Off, hasRadiotap, rtLen } = frame;

  if (fcType === 0 && fcSubtype === 8 && !foundSSID) {
    if (dot11Off + 22 <= data.length) {
      foundAPMac = Array.from(data.slice(dot11Off + 16, dot11Off + 22))
        .map(b => b.toString(16).padStart(2, '0')).join(':');
    }
    const tagOff = dot11Off + 36;
    let j = tagOff;
    while (j + 2 < data.length && j < tagOff + 400) {
      const tagId = data[j];
      const tagLen = data[j + 1];
      if (tagLen === 0 || j + 2 + tagLen > data.length) { j += 2; continue; }
      if (tagId === 0 && tagLen > 0 && tagLen < 33) {
        const rawSSID = new TextDecoder().decode(data.slice(j + 2, j + 2 + tagLen));
        if (/^[\x20-\x7E]+$/.test(rawSSID)) foundSSID = rawSSID;
        break;
      }
      j += 2 + tagLen;
    }
  }

  if (fcType === 2) {
    const hasQoS = (fcSubtype & 0x8) !== 0;
    const dot11HdrLen = 24 + (hasQoS ? 2 : 0);
    const llcOff = dot11Off + dot11HdrLen;

    if (llcOff + 8 <= data.length) {
      if (data[llcOff] === 0xAA && data[llcOff + 1] === 0xAA && data[llcOff + 2] === 0x03) {
        const ethType = (data[llcOff + 6] << 8) | data[llcOff + 7];
        if (ethType === 0x888E) {
          const eapolOff = llcOff + 8;
          if (eapolOff + 8 <= data.length) {
            const keyInfo = (data[eapolOff + 5] << 8) | data[eapolOff + 6];
            const hsNum = (keyInfo >> 4) & 0x3;
            const msgType = hsNum === 1 ? 'M1' : hsNum === 2 ? 'M2' : hsNum === 3 ? 'M3' : 'M4';
            foundEAPOL.push({ type: msgType, keyInfo, offset: i });
            console.log('EAPOL at', i, ':', msgType, 'keyInfo=0x' + keyInfo.toString(16), 'radiotap=' + hasRadiotap);
            i = llcOff + 100;
          }
        }
      }
    }
  }

  if (hasRadiotap) i += rtLen;
}

console.log('\n=== Results ===');
console.log('SSID:', foundSSID);
console.log('AP MAC:', foundAPMac);
console.log('EAPOL frames:', foundEAPOL.length);
foundEAPOL.forEach(f => console.log('  ' + f.type + ' keyInfo=0x' + f.keyInfo.toString(16)));
