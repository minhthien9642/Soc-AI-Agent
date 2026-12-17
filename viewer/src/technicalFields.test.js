import test from 'node:test';
import assert from 'node:assert/strict';
import {commandTokens,technicalKind} from './technicalFields.js';

test('technical presentation uses source field types rather than guessing from prose',()=>{
  assert.equal(technicalKind('commandLine','powershell.exe -NoProfile'),'command');
  assert.equal(technicalKind('parent_command_line','cmd.exe /c whoami'),'command');
  assert.equal(technicalKind('summary','PowerShell was observed at https://example.org'),null);
  assert.equal(technicalKind('source_ip','10.1.2.3'),'ip');
  assert.equal(technicalKind('parentImage','C:\\Windows\\explorer.exe'),'file');
  assert.equal(technicalKind('sha256','abc'),'hash');
  assert.equal(technicalKind('user',false),null);
});
test('syntax tokens preserve suspicious source commands verbatim',()=>{
  for(const source of ['powershell.exe -NoProfile "C:\\A B\\run.ps1"','<img src=x onerror=alert(1)>','héllo\n  --flag\tvalue','']) {
    assert.equal(commandTokens(source).map(token=>token.text).join(''),source);
  }
  const tokens=commandTokens('pwsh -NoProfile "value"');
  assert.ok(tokens.some(token=>token.kind==='flag'));
  assert.ok(tokens.some(token=>token.kind==='string'));
});
