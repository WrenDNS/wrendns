// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.11c; ADR-1118 note (e)) - the CMDB companion's pages: the UI's second entry.
import { mount } from 'svelte';
import '../brand.css';
import './cmdb.css';
import App from './App.svelte';

const target = document.getElementById('app');
if (target) mount(App, { target });
