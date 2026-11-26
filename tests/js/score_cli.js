// Parity helper: node tests/js/score_cli.js <lasso_text.json> <descriptions.json>  ->  JSON [{score, masked}]
const fs = require("fs");
const S = require("../../docs/assets/scoring.js");
const M = S.build(JSON.parse(fs.readFileSync(process.argv[2], "utf8")));
const texts = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
process.stdout.write(JSON.stringify(texts.map(t => { const r = S.score(M, t); return { score: r.score, masked: r.masked }; })));
