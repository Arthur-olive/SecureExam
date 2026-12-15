'use strict';
const digitos = (s) => String(s ?? '').replace(/\D/g, '');

function valido(cpf) {
  const d = digitos(cpf);
  if (d.length !== 11 || /^(\d)\1{10}$/.test(d)) return false;
  const dv = (len) => {
    let soma = 0;
    for (let i = 0; i < len; i++) soma += Number(d[i]) * (len + 1 - i);
    const r = (soma * 10) % 11;
    return r === 10 ? 0 : r;
  };
  return dv(9) === Number(d[9]) && dv(10) === Number(d[10]);
}
const mascarar = (cpf) => {
  const d = digitos(cpf);
  return `***.${d.slice(3, 6)}.${d.slice(6, 9)}-**`;
};
module.exports = { digitos, valido, mascarar };
