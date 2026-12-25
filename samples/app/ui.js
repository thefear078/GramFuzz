// Synthetic frontend/Node static analysis fixture
const https = require("https");

function renderUnsafe(el, htmlStr) {
  el.innerHTML = htmlStr;
}

const agent = new https.Agent({ rejectUnauthorized: false });
module.exports = { renderUnsafe, agent };
