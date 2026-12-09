'use strict';
const net = require('net');

// Minimal loopback FTP server that serves one caller-provided listing line. It
// implements only the control responses basic-ftp's access()+list() need and
// echoes the attacker-controlled listing bytes; it adds no logic of its own, so
// any crash comes from basic-ftp's parser.
function startFtpServer(listingLine) {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      socket.setEncoding('utf8');
      socket.write('220 fake ftp ready\r\n');
      let bufc = '';
      socket.on('data', (data) => {
        bufc += data;
        let idx;
        while ((idx = bufc.indexOf('\n')) >= 0) {
          const cmd = bufc.slice(0, idx).trim();
          bufc = bufc.slice(idx + 1);
          handle(cmd, socket);
        }
      });
      socket.on('error', () => {});
    });
    server.on('error', () => {});
    server.listen(0, '127.0.0.1', () => resolve(server));

    function handle(cmd, socket) {
      const up = cmd.toUpperCase();
      if (up.startsWith('USER') || up.startsWith('PASS')) socket.write('230 ok\r\n');
      else if (up.startsWith('FEAT')) socket.write('211-Features\r\n MLSD\r\n211 End\r\n');
      else if (up.startsWith('PWD')) socket.write('257 "/"\r\n');
      else if (up.startsWith('EPSV')) {
        const dataServer = net.createServer((dsock) => {
          dsock.on('error', () => {});
          dsock.end(listingLine.endsWith('\r\n') ? listingLine : listingLine + '\r\n');
        });
        dataServer.on('error', () => {});
        dataServer.listen(0, '127.0.0.1', () => {
          socket.write('229 Entering Extended Passive Mode (|||' + dataServer.address().port + '|)\r\n');
        });
      }
      else if (up.startsWith('MLSD') || up.startsWith('LIST')) {
        socket.write('150 Here comes the listing\r\n');
        setTimeout(() => socket.write('226 Listing complete\r\n'), 10);
      }
      else socket.write('200 ok\r\n');
    }
  });
}

module.exports = (lib) => {
  const { Client } = lib;
  async function dial(listingLine) {
    const server = await startFtpServer(listingLine);
    const client = new Client(4000);
    await client.access({ host: '127.0.0.1', port: server.address().port, user: 'u', password: 'p', secure: false });
    return { server, client };
  }
  return {
    listFromServer: async (listingLine) => {
      const { client } = await dial(listingLine);
      client.list();  // fire-and-forget: unhandled rejection on the malicious line
      return { dispatched: 'listFromServer' };
    },
    listFromServerAwait: async (listingLine) => {
      const { server, client } = await dial(listingLine);
      try {
        const files = await client.list();
        return files.map((f) => ({ name: f.name, type: f.type, size: f.size }));
      } finally {
        try { client.close(); } catch (e) {}
        try { server.close(); } catch (e) {}
      }
    },
  };
};
