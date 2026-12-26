#requires -Version 7.4
# Prepare one private offline medium using inert data, without executing the payload.
# Run from the trusted checkout. Stage the three RC artifacts in separate directories.
param(
 [Parameter(Mandatory)][string]$Source,
 [Parameter(Mandatory)][string]$Destination,
 [Parameter(Mandatory)][ValidateSet('ubuntu-24.04','windows-2022')][string]$Label,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$Fingerprint,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Commit,
 [Parameter(Mandatory)][long]$RunId
)
$ErrorActionPreference='Stop'
$source=(Resolve-Path -LiteralPath $source).Path
$out=[IO.Path]::GetFullPath($Destination)
function Get-BytesHash([byte[]]$bytes){[Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
function Read-Document([byte[]]$bytes){[Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json -AsHashtable -Depth 40}
function Read-TarTree([byte[]]$bytes, [string]$prefix){
 $tree=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
 $raw=[io.memorystream]::new($bytes,$false)
 $gz=[io.compression.gzipstream]::new($raw,[io.compression.compressionmode]::Decompress)
 $tar=[system.formats.tar.tarreader]::new($gz)
 try{
   while($null -ne ($entry=$tar.GetNextEntry($true))){
     if($entry.EntryType -eq 'Directory' -or !$entry.Name.StartsWith($prefix)){continue}
     $name=$entry.Name.Substring($prefix.Length)
     if(!$name -or $entry.EntryType -notin 'RegularFile','V7RegularFile' -or $name -notmatch '^[a-zA-Z0-9._+/-]+$' -or $name.StartsWith('/') -or $name.Contains('..') -or $entry.Length -gt 150MB){throw "unexpected file $name"}
     $m=[io.memorystream]::new()
     if($entry.DataStream){$entry.DataStream.CopyTo($m)}
     $tree.Add($name,$m.ToArray())
     $m.Dispose()
   }
 }finally{$tar.Dispose();$gz.Dispose();$raw.Dispose()}
 return $tree
}
function Test-Envelope([byte[]]$key,[byte[]]$content,[byte[]]$sig){
 $check=@"
const c=require("node:crypto");
const [key,data,sig]=JSON.parse(require("node:fs").readFileSync(0,"utf8")).map(x=>Buffer.from(x,"base64"));
const pub=c.createPublicKey({type:"spki",format:"der",key});
if(pub.asymmetricKeyType!=="ed25519"||!c.verify(null,data,pub,sig))process.exit(1);
"@
 @([Convert]::ToBase64String($key),[Convert]::ToBase64String($content),[Convert]::ToBase64String($sig)) | ConvertTo-Json -Compress | node -e $check
 if($LASTEXITCODE){throw 'signature'}
}
function New-Archive([string]$file,$tree){
 $raw=[io.filestream]::new($file,[io.filemode]::CreateNew)
 $gz=[io.compression.gzipstream]::new($raw,[io.compression.compressionlevel]::Fastest)
 $tar=[system.formats.tar.tarwriter]::new($gz)
 try{
   foreach($name in ($tree.Keys|Sort-Object -CaseSensitive)){
     $entry=[System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile,"delivery/$name")
     $entry.Mode=[IO.UnixFileMode]$(if($name -match '^(postgres/)?bin/'){493}else{420})
     $entry.ModificationTime=[DateTimeOffset]::FromUnixTimeSeconds(0)
     $entry.DataStream=[io.memorystream]::new($tree[$name],$false)
     $tar.WriteEntry($entry)
     $entry.DataStream.Dispose()
   }
 }finally{$tar.Dispose();$gz.Dispose();$raw.Dispose()}
 $verified=Read-TarTree ([IO.File]::ReadAllBytes($file)) 'delivery/'
 if($verified.Count -ne $tree.Count){throw 'tree length'}
 foreach($name in $tree.Keys){if((Get-BytesHash $tree[$name]) -cne (Get-BytesHash $verified[$name])){throw "media $name"}}
}
function Save-Unique([string]$file,[byte[]]$bytes){
 if([io.file]::Exists($file)){
   if((Get-BytesHash $bytes) -ne (Get-BytesHash ([IO.File]::ReadAllBytes($file)))){throw 'destination conflict'}
 }else{
   $f=[io.filestream]::new($file,[io.filemode]::CreateNew)
   try{$f.Write($bytes,0,$bytes.Length)}finally{$f.Dispose()}
 }
}
$trustedFiles=@('release.spki.der','index.json','index.sig','verify.mjs','install/linux.mjs','install/windows.mjs','install/windows.ps1','install/main.mjs','install/plan.mjs')
$trust=@{}
foreach($path in $trustedFiles){
  $trust[$path]=[IO.File]::ReadAllBytes((Join-Path $source "RC-trust/$path"))
}
$key=$trust['release.spki.der']
if((Get-BytesHash $key) -ne $fingerprint){throw 'key'}
Test-Envelope $key $trust['index.json'] $trust['index.sig']
$idx=Read-Document $trust['index.json']
if($idx.commit -ne $commit -or $idx.run -ne "$runid" -or $idx.keySha256 -ne $fingerprint -or $idx.version -ne '1.0.0-rc.1' -or $idx.publicationApproved -ne $false){throw 'release index'}
$pkg=$idx.packages[$label]
$transport=[IO.File]::ReadAllBytes((Join-Path $source "RC-$label/candidate.tar.gz"))
if((Get-BytesHash $transport) -ne $pkg.archiveSha256){throw 'archive hash'}
$files=Read-TarTree $transport 'delivery/'
$transport=$null
$manifest=Read-Document $files['manifest.json']
if((Get-BytesHash $files['manifest.json']) -ne $pkg.manifestSha256 -or $manifest.files.Count -ne $pkg.files -or $manifest.platform -ne $pkg.platform -or $manifest.version -ne $idx.version){throw 'manifest'}
Test-Envelope $key $files['manifest.json'] $files['manifest.sig']
if(!$pkg -or $pkg.platform -notin 'linux-x64','windows-x64'){throw 'platform'}
if((Get-BytesHash $files['sbom.json']) -ne $pkg.sbomSha256){throw 'sbom'}
$sbom=Read-Document $files['sbom.json']
$lock=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../package-lock.json') |ConvertFrom-Json -AsHashtable
$pin=$lock.packages["node_modules/@embedded-postgres/$($pkg.platform)"]
if($pin.integrity -ne $sbom.database.archive.integrity -or $pin.resolved -notlike 'https://registry.npmjs.org/@embedded-postgres/*'){throw 'postgres pin'}
$net=[Net.Http.HttpClient]::new()
try{$vendor=$net.GetByteArrayAsync($pin.resolved).GetAwaiter().GetResult()}finally{$net.Dispose()}
if(('sha512-'+[convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($vendor))) -cne $pin.integrity){throw 'postgres sha512'}
$pg=Read-TarTree $vendor 'package/native/'
foreach($name in $pg.Keys){
 if($name -cmatch '^(bin|share|lib)/'){$files.Add("postgres/$name",$pg[$name])}
}
foreach($alias in (Read-Document $pg['pg-symlinks.json'])){
 foreach($value in $alias.source,$alias.target){if($value -notmatch '^native/lib/lib[a-zA-Z0-9_+-]+\.so(\.\d+)*$'){throw 'alias'}}
 $files.Add("postgres/"+$alias.target.Substring(7),$pg[$alias.source.Substring(7)])
}
$seen=@{}
foreach($f in $manifest.files){
 if($files[$f.path].Length -ne $f.size -or (Get-BytesHash $files[$f.path]) -cne $f.sha256){throw "manifest mismatch $($f.path)"}
 if($f.path -notmatch '^[a-zA-Z0-9_+.-]+(/[a-zA-Z0-9_+.-]+)*$' -or $f.path.Contains('..')){throw 'invalid entry'}
 $seen.Add($f.path,$true)
}
if($files.Count -ne $seen.Count+2){throw 'additional files'}
foreach($path in $trustedFiles){
 if($path -like 'install/*' -or $path -eq 'verify.mjs'){
   $expected=if($path -eq 'verify.mjs'){'bundle/verify.mjs'}else{$path}
   if((Get-BytesHash $trust[$path]) -ne (Get-BytesHash ([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot "../$expected"))))){throw 'source tools'}
   if((Get-BytesHash $trust[$path]) -ne (Get-BytesHash $files["tools/$path"])){throw 'trusted tools'}
 }
}
"validated $($files.Count) files on $label. Rust $($sbom.rust.packages.Count) Native $($sbom.nativeLibraries.Count) npm $($sbom.npm.Count) $($sbom.node.version) $($sbom.rust.compiler)"

 [void][IO.Directory]::CreateDirectory((Join-Path $out 'trusted/install'))
 foreach($path in $trustedFiles){Save-Unique (Join-Path $out "trusted/$path") $trust[$path]}
 $dest=Join-Path $out "PSina-$($idx.version)-$($pkg.platform).tar.gz"
 New-Archive $dest $files
 Get-FileHash -LiteralPath $dest -Algorithm SHA256|ForEach-Object {"$($_.Hash.ToLowerInvariant()) $($_.Path)"}
