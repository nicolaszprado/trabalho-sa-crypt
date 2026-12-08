import express from 'express';
import { pathToFileURL } from 'node:url';

export function criarApp() {
  const app = express();
  const fila = [];
  app.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  app.use(express.json({ limit: '64kb', inflate: false }));

  app.get('/health', (_req, res) => res.json({ status: 'ok' }));

  app.post('/messages', (req, res) => {
    if (!req.is('application/json')) return res.status(415).json({ error: 'Envie application/json.' });
    const pacote = req.body;
    if (pacote?.version !== 1 || pacote.sender !== 'alice' || pacote.recipient !== 'bob'
        || !pacote.certificate || !['messageHash', 'signature', 'encryptedKey', 'iv', 'authTag', 'ciphertext']
          .every((campo) => typeof pacote[campo] === 'string')) {
      return res.status(400).json({ error: 'Pacote inválido.' });
    }
    // O servidor só guarda o pacote. A confiança será verificada em Bob.
    fila.push(pacote);
    res.status(201).json({ status: 'queued' });
  });

  app.head('/messages/bob', (_req, res) => res.set('Allow', 'GET').status(405).end());
  app.get('/messages/bob', (_req, res) => res.json({ messages: fila.splice(0) }));
  app.use((_req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));
  app.use((erro, _req, res, _next) => {
    const status = erro.status >= 400 && erro.status < 500 ? erro.status : 500;
    res.status(status).json({ error: status === 413 ? 'Limite de 64 KiB excedido.' : 'Não foi possível processar o request.' });
  });
  return app;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const porta = Number(process.env.PORT ?? 3000);
  if (!Number.isInteger(porta) || porta < 1 || porta > 65535) {
    console.error('PORT deve estar entre 1 e 65535.');
    process.exitCode = 1;
  } else {
    criarApp().listen(porta, '127.0.0.1', (erro) => {
      if (erro) { console.error('Não foi possível abrir a porta:', erro.code); process.exitCode = 1; }
      else console.log(`Servidor em http://127.0.0.1:${porta}`);
    });
  }
}
