#!/bin/sh

cd "$(dirname "$0")" || exit 1
python3 setup.py bdist_wheel
