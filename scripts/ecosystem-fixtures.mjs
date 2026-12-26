// T165 only. Run after checking each production patch and before building the
// test drivers. Neither production executable nor any release source is edited.
// A14's test job receives bytes from an actual Lode read instead of "tide-one".
// The private A13 test driver also exercises Shnir's native import_report.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join} from 'node:path';

const hashes={};
function transform(path,from,to) {
  const original=readFileSync(path,'utf8').replaceAll('\r\n','\n');
  assert.equal(original.split(from).length,2,'Unexpected test driver in '+path);
  const updated=original.replace(from,to);
  writeFileSync(path,updated);
  const sha=x=>createHash('sha256').update(x).digest('hex');
  hashes[path]={original:sha(original),modified:sha(updated)};
}
transform('product/crates/smelter/src/server/channels/tests.rs',
  'for (name, project, channel) in [\n        ("tide-one", "tide", "qa"),',
  'let package = std::env::var("ECOSYSTEM_PACKAGE")?;\n    for (name, project, channel) in [\n        (package.as_str(), "tide", "qa"),');
transform('shnir/crates/shnir-ops/examples/shnir_lab.rs',
  '"publish" => app.register(&a, p, input.clone()).await,',
  `"import-smelter" => {
            let (code, _) = app.import_report(&a, p, input.clone()).await?;
            if !app.work(now()).await? {
                return Err(BAD);
            }
            Ok(json!({"status":code}))
        }
        "publish" => app.register(&a, p, input.clone()).await,`);
writeFileSync(join(process.env.RUNNER_TEMP,'ecosystem-fixtures.json'),JSON.stringify(hashes,null,2)+'\n',
  {flag:'wx'});
