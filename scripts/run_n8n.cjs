// Keep the existing npm n8n installation/configuration; translate a targeted
// Windows Ctrl+Break into n8n's existing graceful SIGINT shutdown handler.
'use strict';
const cli = process.argv[2];
if (!cli) throw new Error('Missing n8n CLI path');
process.on('SIGBREAK', () => process.emit('SIGINT'));
process.argv = [process.execPath, cli, 'start'];
require(cli);
