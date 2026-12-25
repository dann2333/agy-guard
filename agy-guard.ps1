$guard = Join-Path $PSScriptRoot "agy-guard"
python -c "import sys, runpy; p=sys.argv[1]; sys.argv=[p]+sys.argv[2:]; runpy.run_path(p, run_name='__main__')" $guard @args
exit $LASTEXITCODE
