// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

import init from './pkg/zapfast.js';
init().catch(error => {
  console.error('zapfast backend worker could not start:', error);
});
