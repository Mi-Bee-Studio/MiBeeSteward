<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see the main repository's LICENSE-COMMERCIAL.md.
-->

<!--
  资产 place → 导出与集成 tab: export & integration center — Prometheus SD
  management (preview / URL / confirm) plus SSH / Zabbix / NetBox config
  exports. Lives under Assets because everything it exports is the asset
  inventory itself.
-->
<script lang="ts">
	import { m } from '#lib/i18n-paraglide.ts';
	import ExportCenter from '#lib/components/ExportCenter.svelte';
</script>

<div class="p-4 sm:p-6">
	<h1 class="text-lg font-semibold text-text mb-4">{m['exportCenter.Title']()}</h1>
	<ExportCenter />
</div>
