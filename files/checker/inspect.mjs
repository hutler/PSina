// Run only in the short-lived restricted checker. Input and verdict use pipes.
import {createHash} from 'node:crypto';
import {crc32,inflateSync} from 'node:zlib';
import jpeg from 'jpeg-js';
import png from 'pngjs';
import pdf from 'pdf-lib';

const cap=25*1024**2;
let length=0;
const chunks=[];
for await(const chunk of process.stdin){
  length+=chunk.length;
  if(length>cap)process.exit(2);
  chunks.push(chunk);
}
const bytes=Buffer.concat(chunks);
const requireValid=ok=>{if(!ok)throw Error('format');};

function checkPNG(){
  requireValid(bytes.subarray(0,8).toString('hex')==='89504e470d0a1a0a');
  let offset=8,parts=0,ended=false;
  while(offset<length){
    requireValid(!ended && ++parts<10000);
    const size=bytes.readUInt32BE(offset),end=offset+8+size;
    const type=bytes.toString('latin1',offset+4,offset+8);
    requireValid(end+4<=length && /^[a-zA-Z]{4}$/.test(type));
    requireValid(crc32(bytes.subarray(offset+4,end))===bytes.readUInt32BE(end));
    if(offset===8){
      requireValid(type==='IHDR' && size===13);
      const w=bytes.readUInt32BE(16),h=bytes.readUInt32BE(20);
      requireValid(w>0 && h>0 && w*h<=12000000);
    }else requireValid(type!=='IHDR' && type!=='acTL');
    if(type==='IEND'){requireValid(size===0);ended=true;}
    offset=end+4;
  }
  requireValid(ended && png.PNG.sync.read(bytes,{checkCRC:true}).data.length>0);
}

function checkJPEG(){
  requireValid(bytes.readUInt16BE()===0xffd8 && bytes.readUInt16BE(length-2)===0xffd9);
  // A decoder may quietly accept a second file appended after EOI.
  let p=2,segments=0;
  while(p<length){
    requireValid(bytes[p++]===255 && ++segments<65536);
    while(bytes[p]===255)p++;
    const tag=bytes[p++];
    if(tag===0xd9){requireValid(p===length);break;}
    requireValid(tag>=0xc0 && tag!==0xd8);
    const n=bytes.readUInt16BE(p);
    requireValid(n>=2 && p+n<=length);
    p+=n;
    if(tag===0xda){
      while(p<length && (bytes[p]!==255 || bytes[p+1]===0 ||
        (bytes[p+1]>=0xd0 && bytes[p+1]<=0xd7)))p+=bytes[p]===255?2:1;
    }
  }
  requireValid(jpeg.decode(bytes,{tolerantDecoding:false,maxResolutionInMP:12,
    maxMemoryUsageInMB:112}).data.length>0);
}

async function checkPDF(){
  requireValid(/^%PDF-(1\.[0-7]|2\.0)\s/.test(bytes.toString('latin1',0,10)));
  const trailer=bytes.toString('latin1',Math.max(0,length-1024));
  const xref=/startxref\s+(\d+)\s+%%EOF\s*$/.exec(trailer);
  requireValid(xref && +xref[1]<length && /^(xref\s|\d+\s+\d+\s+obj\s)/.test(
    bytes.toString('latin1',+xref[1],+xref[1]+40)));
  const doc=await pdf.PDFDocument.load(bytes,{updateMetadata:false,throwOnInvalidObject:true});
  requireValid(!doc.isEncrypted && doc.getPageCount()>0 && doc.getPageCount()<=2000);
  const unsafe=new Set(['JS','JavaScript','AA','OpenAction','Launch','Action','URI','SubmitForm',
    'ImportData','GoToR','GoToE','EmbeddedFile','EmbeddedFiles','Filespec','RichMedia',
    'FileAttachment','XFA','AcroForm','Movie','Sound','Rendition','Encrypt','F','EF']);
  let budget=180000,expanded=0;
  function walk(value,depth=0){
    requireValid(depth<64 && --budget>=0);
    if(value instanceof pdf.PDFName)requireValid(!unsafe.has(value.decodeText()));
    if(value instanceof pdf.PDFDict){
      for(const [key,item] of value.entries()){walk(key,depth+1);walk(item,depth+1);}
    }else if(value instanceof pdf.PDFArray){
      for(const item of value.asArray())walk(item,depth+1);
    }else if(value instanceof pdf.PDFRawStream){
      walk(value.dict,depth+1);
      const filter=value.dict.get(pdf.PDFName.of('Filter'))?.toString();
      const raw=value.getContents();
      if(filter==='/FlateDecode')expanded+=inflateSync(raw,{maxOutputLength:32*1024**2}).length;
      else {requireValid(!filter||filter==='/DCTDecode');expanded+=raw.length;}
      requireValid(expanded<=64*1024**2);
    }
  }
  for(const [,value] of doc.context.enumerateIndirectObjects())walk(value);
}

let result='rejected';
try {
  requireValid(!bytes.includes('EICAR-STANDARD-ANTIVIRUS-TEST-FILE'));
  if(process.argv[2]==='image/png')checkPNG();
  else if(process.argv[2]==='image/jpeg')checkJPEG();
  else if(process.argv[2]==='application/pdf')await checkPDF();
  else throw Error('format');
  result='ready';
}catch{}
process.stdout.write(result+' '+createHash('sha256').update(bytes).digest('hex'));
