# Forensic Lab

[![api](https://github.com/beladevduarte/forensic-lab/actions/workflows/api.yml/badge.svg?branch=main)](https://github.com/beladevduarte/forensic-lab/actions/workflows/api.yml)
[![analyzer](https://github.com/beladevduarte/forensic-lab/actions/workflows/analyzer.yml/badge.svg?branch=main)](https://github.com/beladevduarte/forensic-lab/actions/workflows/analyzer.yml)
[![frontend](https://github.com/beladevduarte/forensic-lab/actions/workflows/frontend.yml/badge.svg?branch=main)](https://github.com/beladevduarte/forensic-lab/actions/workflows/frontend.yml)
[![ponta-a-ponta](https://github.com/beladevduarte/forensic-lab/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/beladevduarte/forensic-lab/actions/workflows/e2e.yml)

Laboratório de investigação digital: registro de evidências com hash, cadeia de custódia à prova de adulteração, linha do tempo unificada de logs, correlação de eventos e relatório técnico.

> *Digital forensics lab: hashed evidence, a tamper-evident chain of custody, a unified log timeline and attack correlation mapped to MITRE ATT&CK. C#, Python and Angular.*

**Demonstração online:** [beladevduarte.github.io/forensic-lab](https://beladevduarte.github.io/forensic-lab/). Abre no navegador com um caso fictício completo. Os hashes e a cadeia de custódia são recalculados na sua máquina.

![Achados do caso: web shell, força bruta, movimento lateral e log apagado](docs/telas/achados.png)

Feito para responder às perguntas que uma perícia precisa responder com prova, não com confiança:

- **Esta é a mesma evidência que foi coletada?** MD5, SHA-1 e SHA-256 calculados na entrada, comparação com o hash anotado na aquisição e reverificação a qualquer momento.
- **Quem teve a evidência, quando e para quê?** Cada ação entra numa cadeia de custódia encadeada por SHA-256. Alterar ou apagar um registro quebra todos os seguintes, e a verificação aponta qual.
- **O que aconteceu, em que ordem?** Logs de Linux, servidor web, Windows e histórico de shell normalizados em UTC numa linha do tempo só, com cada evento apontando arquivo e linha de origem.
- **Isso foi um ataque?** Regras de correlação ligam força bruta a acesso, acesso a escalada, conta comprometida a movimento lateral, e mapeiam no MITRE ATT&CK.

### Linha do tempo

Quatro fontes com formatos e fusos diferentes, uma ordem só. Em vermelho, os períodos com achados:

![Linha do tempo unificada com histograma e filtros](docs/telas/linha-do-tempo.png)

### Cadeia de custódia

![Cadeia de custódia íntegra, com o hash de cada registro](docs/telas/custodia.png)

## Componentes

| Parte | Tecnologia | Função |
| --- | --- | --- |
| `src/ForensicLab.Api` | C#, ASP.NET Core, EF Core, SQLite | Casos, evidências, custódia, linha do tempo, relatório |
| `analyzer/` | Python 3.12+, sem dependências | Leitura de logs, correlação, verificação independente da cadeia |
| `frontend/` | Angular 22 | Painel de investigação |

## Integridade

### Evidências

O arquivo recebido é gravado em `store/ab/cd/<sha256>`: o nome é o próprio hash, então uma cópia trocada não consegue se passar pela original, e duas evidências idênticas ocupam o espaço de uma. O arquivo fica somente leitura.

Os três hashes são calculados na mesma leitura do fluxo, sem carregar o arquivo em memória. Se quem registra informa o SHA-256 anotado na aquisição, o servidor recusa um arquivo diferente e deixa a recusa registrada na custódia. O painel calcula o SHA-256 no navegador antes do envio, o que protege também o caminho até o servidor.

Imagens de disco grandes demais para enviar podem ser registradas como **evidência externa**: hash, tamanho e onde a mídia está guardada.

### Cadeia de custódia

Cada registro guarda o hash do anterior:

```
hash = SHA-256( seq ␟ caso ␟ evidência ␟ ação ␟ responsável ␟ data UTC ␟ detalhe ␟ hash anterior )
```

O separador é o caractere U+001F e a data vai com 7 casas decimais (`2026-12-01T10:15:30.1234560Z`). O formato está fixado por um vetor de teste usado pelos dois lados, C# e Python.

Três camadas de proteção:

1. **Banco**: gatilhos do SQLite recusam `UPDATE` e `DELETE` nos registros de custódia e nos hashes das evidências, venha o comando da aplicação ou de um cliente SQL.
2. **Encadeamento**: quem desliga os gatilhos e reescreve um registro quebra o elo com o seguinte. Recalcular o hash do registro alterado não resolve, porque o próximo guarda o valor antigo.
3. **Verificação externa**: a cadeia exportada em JSON é conferida pelo analisador em Python, sem passar pela API.

```bash
curl -s localhost:5080/api/v1/cases/1/custody > custodia.json
forensic-analyzer verify-chain custodia.json
```

A custódia registra sozinha: abertura e encerramento do caso, registro e recusa de evidência, verificação de integridade, cópia retirada, análise importada (com o SHA-256 do lote) e relatório emitido (com o SHA-256 do documento). Cada ação e o registro dela são gravados na mesma transação: não existe evidência sem custódia nem custódia de algo que falhou. Caso encerrado não aceita evidência, análise nem edição; para mudar algo é preciso reabrir, e a reabertura fica registrada. Transferências, lacres e observações são registradas à mão, a partir de uma lista fechada de ações.

O nome de quem age vai no cabeçalho `X-Investigator` em toda escrita; sem ele a API recusa. Como cabeçalho HTTP só aceita ASCII, o nome vai em percent-encoding (`Lu%C3%ADsa`) e a API decodifica.

## Analisador

```bash
pip install ./analyzer

forensic-analyzer hash imagem.E01
forensic-analyzer analyze auth.log access.log Security.jsonl deploy.bash_history \
  --year 2026 --tz=-03:00 --host srv-web-01 -o analise.json
forensic-analyzer analyze ... --push http://localhost:5080 --case 1 --evidence 2 --investigator "Seu nome"
```

Formatos reconhecidos automaticamente:

| Formato | Exemplos de evento |
| --- | --- |
| syslog / auth.log (BSD e RFC 3339) | login SSH aceito e recusado, sudo, conta criada, inclusão em grupo, crontab |
| access log combinado (nginx, Apache) | requisição com método, caminho, status e user agent |
| Windows em JSON (`Get-WinEvent \| ConvertTo-Json`) | 4624, 4625, 4688, 4720, 4732, 1102, 7045 e outros |
| histórico do bash com `HISTTIMEFORMAT` | comandos com horário |

Detalhes que mudam o resultado de uma perícia:

- O syslog BSD não tem ano nem fuso. O ano vem de `--year` e vira quando o mês volta (dezembro para janeiro); o fuso vem de `--tz`. Tudo é convertido para UTC.
- A linha `Invalid user` e o `Failed password` seguinte são a mesma tentativa. Contar as duas dobraria a força bruta.
- Linhas não reconhecidas não somem: são listadas, para a pessoa investigadora saber o que ficou de fora.

### Regras de correlação

| Regra | O que liga | ATT&CK |
| --- | --- | --- |
| FL-001 | Rajada de logins recusados da mesma origem contra o mesmo host | T1110.001 |
| FL-002 | Login aceito da mesma origem logo depois da força bruta | T1078 |
| FL-003 | Uma origem testando muitas contas diferentes | T1110.003 |
| FL-004 | sudo na sessão aberta pelo acesso suspeito | T1548.003 |
| FL-005 | Shell de root via sudo | T1548.003 |
| FL-006 | Download pela linha de comando, download seguido de `chmod +x`, `curl \| sh`, PowerShell codificado | T1105, T1059 |
| FL-007 | Conta criada, crontab substituído, chave em `authorized_keys`, serviço instalado | T1136, T1053, T1098.004, T1543 |
| FL-008 | Log de segurança apagado, `history -c`, truncamento de `/var/log` | T1685.005, T1070.003 |
| FL-009 | Inclusão em grupo privilegiado | T1098 |
| FL-010 | Varredura do site, com identificação da ferramenta | T1595.002 |
| FL-011 | Script em pasta de upload executado com parâmetro de comando, ligado ao POST que o enviou | T1505.003 |
| FL-012 | Conta comprometida num host autenticando em outro | T1021 |
| FL-013 | A mesma origem suspeita em fontes diferentes | |

Todo achado lista os eventos que o sustentam. No painel, "ver eventos" abre a linha do tempo filtrada por eles, para conferir na evidência original em vez de confiar na regra.

## Caso de demonstração

`samples/caso-demo` traz um incidente completo e fictício: varredura do site com Nikto, web shell enviado pelo formulário de foto de perfil, força bruta no SSH, acesso com a conta `deploy`, sudo, conta nova no grupo `sudo`, crontab, chave SSH plantada, ferramenta baixada, tentativa de apagar o log, e a mesma conta entrando por RDP no servidor de arquivos, criando um administrador, instalando um serviço e limpando o log de segurança. IPs de documentação (RFC 5737), nomes inventados.

O workflow `ponta-a-ponta` roda esse caso a cada PR: sobe a API, registra as evidências com o hash da aquisição, confirma que um arquivo diferente é recusado, importa a análise, emite o relatório e confere a cadeia pelo analisador.

## Como rodar

Com Docker:

```bash
docker compose up --build
# painel em http://localhost:8080
```

Para definir chave de API, use `FORENSIC_API_KEY=... docker compose up`. A porta fica presa a `127.0.0.1`: o laboratório guarda evidência e não deve ficar exposto na rede.

Sem Docker:

```bash
dotnet run --project src/ForensicLab.Api --urls http://localhost:5080
cd frontend && npm ci && npm start          # http://localhost:4200
```

### Demonstração online

O painel publicado no GitHub Pages não tem servidor. O caso foi montado numa API em execução e gravado por `frontend/scripts/gravar-demo.mjs`. A conferência da cadeia foi portada para TypeScript e é testada contra os registros que a API em C# gerou. Para rodar localmente: `cd frontend && npx ng serve --configuration demo`.

## Testes

```bash
dotnet test ForensicLab.slnx
cd analyzer && pip install -e ".[dev]" && python -m pytest -q && ruff check .
cd frontend && npx ng test --watch=false
```

## Limites

- O laboratório preserva e organiza; não adquire. A cópia forense da mídia (FTK Imager, `dc3dd`, `ewfacquire`) acontece antes, e o hash anotado ali é o que deve ser informado no registro.
- A cadeia prova que os registros não mudaram depois de gravados. Não prova que o que foi registrado é verdade: isso continua dependendo de quem registra.
- Quem controla o servidor pode apagar o banco inteiro e começar de novo. Para isso, guarde fora dele o último hash da cadeia (ele sai no relatório) ou envie os relatórios para um repositório de escrita única.
- As regras de correlação apontam onde olhar. Achado não é conclusão.
- Use apenas com evidências que você tem autorização para analisar.

## Licença

Todos os direitos reservados. O código está público para leitura e avaliação; para reutilizar, peça autorização. Veja o arquivo [LICENSE](LICENSE).
