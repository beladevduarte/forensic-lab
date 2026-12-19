import { HttpParams } from '@angular/common/http';
import snapshot from '../../demo-data/snapshot.json';
import { ChainCheck, CustodyEvent, TimelineEvent } from '../core/models';
import { DemoBackend, verifyChain } from './demo-backend';

const params = (q: Record<string, string> = {}) => new HttpParams({ fromObject: q });
const setup = (file = 'conteúdo trocado') => new DemoBackend(JSON.stringify(snapshot), async () => new Blob([file]));

describe('DemoBackend', () => {
  it('confere no navegador a cadeia gravada pela API em C#', async () => {
    const check = await verifyChain(snapshot.custody as CustodyEvent[]);
    expect(check).toMatchObject({ valid: true, events: snapshot.custody.length, headHash: snapshot.custody.at(-1)!.hash });
  });

  it('aponta o registro adulterado', async () => {
    const forged = structuredClone(snapshot.custody) as CustodyEvent[];
    forged[3].actor = 'Outra pessoa';
    expect(await verifyChain(forged)).toMatchObject({ valid: false, brokenAtSeq: 4 });
  });

  it('encadeia registros novos', async () => {
    const backend = setup();
    await backend.handle('POST', '/cases/1/custody', params(), { action: 'observação', details: 'teste', evidenceId: null });
    const { body } = await backend.handle('GET', '/cases/1/custody/verify', params(), null);
    expect(body as ChainCheck).toMatchObject({ valid: true, events: snapshot.custody.length + 1 });
  });

  it('acusa evidência diferente da registrada', async () => {
    const { body } = await setup().handle('POST', '/evidence/1/verify', params(), {});
    expect(body).toMatchObject({ intact: false, evidence: { lastVerification: 'Mismatch' } });
  });

  it('filtra a linha do tempo pelos eventos de um achado', async () => {
    const refs = snapshot.findings[0].eventRefs;
    const { body } = await setup().handle('GET', '/cases/1/timeline', params({ refs: refs.join(',') }), null);
    expect((body as { items: TimelineEvent[] }).items.map((t) => t.ref).sort()).toEqual([...refs].sort());
  });
});
