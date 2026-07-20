const fs = require('fs');
const file = process.argv[2];
const d = fs.readFileSync(file);
const buf = new Uint8Array(d);
const view = new DataView(d.buffer, d.byteOffset, d.byteLength);

console.log('=== File Info ===');
console.log('Size:', buf.length, 'bytes');

console.log('\n=== Header ===');
const magic = view.getUint32(0, true);
const magicStr = magic.toString(16);
let format = 'UNKNOWN';
if (magic === 0xa1b2c3d4) format = 'PCAP (LE)';
else if (magic === 0xd4c3b2a1) format = 'PCAP (BE)';
else if (magic === 0x0a0d0d0a) format = 'PCAPNG';
console.log('Magic: 0x' + magicStr + ' -> ' + format);

// Print first 40 bytes
console.log('Hex (first 40):', Array.from(buf.slice(0, 40)).map(b => b.toString(16).padStart(2, '0')).join(' '));

// Scan for EAPOL (EtherType 0x888E)
console.log('\n=== Scanning for EAPOL frames ===');
let eapolCount = 0;
for (let i = 0; i < buf.length - 14; i++) {
  const ethType = (buf[i + 12] << 8) | buf[i + 13];
  if (ethType === 0x888E) {
    eapolCount++;
    const eapolOff = i + 14;
    const ver = buf[eapolOff];
    const type = buf[eapolOff + 1];
    const len = (buf[eapolOff + 2] << 8) | buf[eapolOff + 3];
    console.log('  EAPOL #' + eapolCount + ' at offset ' + i + ': ver=' + ver + ' type=' + type + ' len=' + len);
    if (eapolOff + 4 + 95 <= buf.length) {
      const keyDesc = buf[eapolOff + 4];
      const keyInfo = (buf[eapolOff + 5] << 8) | buf[eapolOff + 6];
      console.log('    Key Desc Type=' + keyDesc + ' KeyInfo=0x' + keyInfo.toString(16));
    }
  }
}
console.log('Total EAPOL frames:', eapolCount);

// Scan for Radiotap headers (version=0, pad=0, len>0)
console.log('\n=== Scanning for Radiotap headers ===');
let rtCount = 0;
for (let i = 0; i < buf.length - 4; i++) {
  if (buf[i] === 0x00 && buf[i + 1] === 0x00) {
    const rtLen = (buf[i + 2] << 8) | buf[i + 3];
    if (rtLen > 8 && rtLen < 256) {
      rtCount++;
      if (rtCount <= 5) {
        console.log('  Radiotap at offset ' + i + ': len=' + rtLen);
        // Check if followed by 802.11 frame
        if (i + rtLen + 24 <= buf.length) {
          const fc = buf[i + rtLen];
          const fcType = (fc >> 2) & 0x3;
          const fcSubtype = (fc >> 4) & 0xF;
          console.log('    802.11 FC=0x' + fc.toString(16) + ' type=' + fcType + ' subtype=' + fcSubtype);
        }
      }
    }
  }
}
console.log('Total Radiotap headers:', rtCount);

// Scan for SSID tags in raw bytes
console.log('\n=== Scanning for SSID tags (Tag 0) ===');
let ssidCount = 0;
for (let i = 0; i < buf.length - 4; i++) {
  if (buf[i] === 0x00 && buf[i + 1] > 0 && buf[i + 1] < 33) {
    const len = buf[i + 1];
    if (i + 2 + len <= buf.length) {
      const bytes = buf.slice(i + 2, i + 2 + len);
      const text = new TextDecoder().decode(bytes);
      if (/^[\x20-\x7E]+$/.test(text)) {
        ssidCount++;
        if (ssidCount <= 10) console.log('  SSID at offset ' + i + ': "' + text + '"');
      }
    }
  }
}
console.log('Total SSID tags:', ssidCount);

// Dump first 200 bytes as hex for visual inspection
console.log('\n=== Hex dump (first 200 bytes) ===');
for (let i = 0; i < Math.min(200, buf.length); i += 16) {
  const hex = Array.from(buf.slice(i, i + 16)).map(b => b.toString(16).padStart(2, '0')).join(' ');
  const ascii = Array.from(buf.slice(i, i + 16)).map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
  console.log(i.toString(16).padStart(4, '0') + '  ' + hex.padEnd(48) + '  ' + ascii);
}
