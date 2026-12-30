import pathlib
pv=pathlib.Path('dm/gfx/nvn/nvn_pv_mesh.inc').read_text(); mt=pathlib.Path('dm/gfx/nvn/nvn_mtl.m').read_text(); h=pathlib.Path('dm/gfx/nvn/hle_nvn.c').read_text()
for n in ['sib_plan','sib_plan_range','sib_copy','mdx_find_sib']:
    assert n in pv+mt, n
assert '<<<<<<<' not in mt+pv
assert 'getenv("DM_FPS")' in h and 'present cap applied' in h and 'DM_GAME_FPS_CAP' in h
assert 'bcp_log_only' in mt and 'no BC block copy' in mt and 'bc_alias_copy_suppressed' in mt
print('sib/fps/alias regression checks passed')
