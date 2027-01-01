import re
import setuptools


with open('README.md', 'r') as f:
    long_description = f.read()

with open('tsubame/traceroute.py', 'r') as f:
    version = re.search(r'^__version__ = "(.+)"$', f.read(), re.M).group(1)


setuptools.setup(
    name='tsubame',
    version=version,
    description='Quick Traceroute',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/nbtk/tsubame',
    author='nbtk',
    license='BSD',
    classifiers=[
        'Development Status :: 3 - Alpha',
        'Programming Language :: Python :: 3',
        'License :: OSI Approved :: BSD License',
        'Typing :: Typed',
    ],
    packages=setuptools.find_packages(),
    package_data={'tsubame': ['py.typed']},
    install_requires=[],
    python_requires='>=3.11',
    entry_points={
        'console_scripts': [
            'tsubame=tsubame.traceroute:main',
        ],
    },
)
