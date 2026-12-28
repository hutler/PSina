import {createRequire} from 'node:module';
import {crc32} from 'node:zlib';
const require=createRequire(new URL('../../files/checker/package.json',import.meta.url));
const pixels={width:2,height:2,data:Buffer.alloc(16,123)};
export const jpeg=require('jpeg-js').encode(pixels).data;
export const png=require('pngjs').PNG.sync.write(pixels);
export async function makePDF(active=false) {
  const {PDFDocument,PDFName}=require('pdf-lib');
  const doc=await PDFDocument.create();
  doc.addPage([210,297]);
  if(active)doc.catalog.set(PDFName.of('OpenAction'),PDFName.of('JavaScript'));
  return Buffer.from(await doc.save());
}
export function largePNG(n=25*1024**2) {
  const extra=Buffer.alloc(n-png.length);
  extra.writeUInt32BE(extra.length-12);
  extra.write('psIn',4);
  extra.writeUInt32BE(crc32(extra.subarray(4,-4)),extra.length-4);
  return Buffer.concat([png.subarray(0,-12),extra,png.subarray(-12)]);
}
