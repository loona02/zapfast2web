// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

import init from './pkg/zapfast.js';

// Content security policy of the worker refuses inline styles, so the failure text goes into an element with a class of style.css.
init().catch(error => {
  console.error('ZapFast could not start:', error);
  const message = document.createElement('p');
  message.className = 'boot-error';
  message.textContent = `ZapFast could not start: ${error}`;
  document.body.replaceChildren(message);
});
