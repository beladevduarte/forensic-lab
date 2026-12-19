// Monta o caso de demonstração numa API em execução e grava as respostas para o painel online.
// O painel da demonstração não tem servidor: lê o que a API respondeu aqui.
//
//   forensic-analyzer analyze ../samples/caso-demo/* --year 2026 --tz -03:00 --host srv-web-01 -o ../.tmp/analise.json
//   node scripts/gravar-demo.mjs http://localhost:5080 ../.tmp/analise.json
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [url, analysisFile] = process.argv.slice(2);
const root = join(import.meta.dirname, '..', '..');
const out = join(root, 'frontend', 'src', 'demo-data');
const api = `${url}/api/v1`;
const who = { 'X-Investigator': encodeURIComponent('Perita Demonstração') };

async function call(path, init = {}) {
  const r = await fetch(api + path, { ...init, headers: { ...who, ...init.headers } });
  if (!r.ok) throw new Error(`${init.method ?? 'GET'} ${path}: ${r.status} ${await r.text()}`);
  return r;
}
const json = async (path) => (await call(path)).json();
const send = async (method, path, body) =>
  (await call(path, { method, body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } })).json();

const created = await send('POST', '/cases', {
  title: 'Invasão do servidor web e movimento até o servidor de arquivos',
  description:
    'Caso fictício. O provedor avisou sobre tráfego suspeito saindo do srv-web-01. Foram coletados os logs de ' +
    'autenticação e do nginx, o histórico de shell da conta deploy e o log de segurança do Windows do FS-01.',
});
const id = created.id;

const samples = [
  ['auth.log', 'Log de autenticação do srv-web-01', '/var/log/auth.log'],
  ['access.log', 'Log de acesso do nginx', '/var/log/nginx/access.log'],
  ['deploy.bash_history', 'Histórico de shell da conta deploy', '/home/deploy/.bash_history'],
  ['FS-01-Security.jsonl', 'Log de segurança do Windows, exportado do FS-01', 'Security.evtx do FS-01'],
];
mkdirSync(join(out, 'evidencias'), { recursive: true });
for (const [name, description, source] of samples) {
  const file = join(root, 'samples', 'caso-demo', name);
  const bytes = readFileSync(file);
  const form = new FormData();
  form.append('file', new Blob([bytes]), name);
  form.append('description', description);
  form.append('kind', 'Log');
  form.append('source', source);
  form.append('acquiredAt', '2026-11-28T14:00:00Z');
  form.append('expectedSha256', createHash('sha256').update(bytes).digest('hex'));
  await call(`/cases/${id}/evidence`, { method: 'POST', body: form });
  copyFileSync(file, join(out, 'evidencias', name));
}

await send('POST', `/cases/${id}/custody`, {
  action: 'lacrada', evidenceId: null, details: 'Mídia de coleta lacrada, lacre 004512, cofre 2',
});
const { events, findings, analyzer } = JSON.parse(readFileSync(analysisFile, 'utf8'));
await send('POST', `/cases/${id}/analysis`, { analyzer, events, findings, evidenceId: null });
await send('PATCH', `/cases/${id}`, {
  conclusion:
    'A conta deploy foi comprometida por força bruta no SSH. Com ela, quem invadiu obteve root no srv-web-01, criou ' +
    'uma conta para manter o acesso e autenticou no FS-01. Recomenda-se trocar as credenciais, desativar login por ' +
    'senha no SSH e reinstalar os dois servidores a partir de imagem confiável.',
});

const base = `/cases/${id}`;
const report = async (format) => {
  const r = await call(`${base}/report?format=${format}`);
  return { text: await r.text(), sha256: r.headers.get('X-Report-Sha256') };
};
const reports = { html: await report('html'), md: await report('md') };
const snapshot = {
  case: await json(base),
  evidence: await json(`${base}/evidence`),
  custody: await json(`${base}/custody`),
  timeline: (await json(`${base}/timeline?limit=1000`)).items,
  summary: await json(`${base}/timeline/summary`),
  findings: await json(`${base}/findings`),
  reports,
};
writeFileSync(join(out, 'snapshot.json'), JSON.stringify(snapshot));
console.log(`${snapshot.timeline.length} eventos, ${snapshot.findings.length} achados, ${snapshot.custody.length} registros de custódia`);
