'use strict';
// Reads the password from stdin so it does not land in shell history:
//   npm run hash-password   (then type the password and press Ctrl-D)
// or: printf '%s' 'my-password' | npm run --silent hash-password
const { hashPassword } = require('../src/auth');

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', () => {
  const password = input.replace(/\r?\n$/, '');
  if (password.length < 12) {
    console.error('Password must be at least 12 characters.');
    process.exit(1);
  }
  console.log(`ADMIN_PASSWORD_HASH=${hashPassword(password)}`);
});
