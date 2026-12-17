const keyName = key => String(key).split('.').at(-1).replace(/[^a-z0-9]/gi,'').toLowerCase();

// Classify the source field, never guess a command from arbitrary prose.
export function technicalKind(key, value) {
  if (typeof value !== 'string') return null;
  const name=keyName(key);
  if (/^(parent)?command(line)?$|^cmdline$|^script(blocktext|content)?$|^decoded(command|script)$|^inspectencodedcommand$/.test(name)) return 'command';
  if (/^(sha(1|256|384|512)|md5|hash|hashes)$/.test(name)) return 'hash';
  if (/^(src|source|dst|dest|destination|remote|local)?ip(v[46])?(address)?s?$/.test(name)) return 'ip';
  if (/^(host(name)?s?|computer(name)?|assetname|agentname)$/.test(name)) return 'host';
  if (/^(user(name)?s?|targetusername|subjectusername|account(name)?)$/.test(name)) return 'user';
  if (/^(domain(name)?s?|url|uri)$/.test(name)) return 'domain';
  if (/^(parent)?image$|^(file|executable)(name|path)?$|^path$/.test(name)) return 'file';
  return null;
}

export function commandTokens(text) {
  return String(text).split(/("[^"\r\n]*"|'[^'\r\n]*'|https?:\/\/[^\s"']+|(?:[A-Z]:\\|\\\\)[^\s"']+|(?:^|(?<=\s))--?[\w-]+)/gi).filter(Boolean).map(text => ({
    text, kind:/^["']/.test(text)?'string':/^--?\w/.test(text)?'flag':/^(https?:|[A-Z]:\\|\\\\)/i.test(text)?'path':'plain'
  }));
}
