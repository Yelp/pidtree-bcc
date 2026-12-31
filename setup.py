from __future__ import annotations

import re

import setuptools

with open("README.md") as fh:
    long_description = fh.read()

with open("pidtree_bcc/__init__.py") as fh:
    version = re.search(r"__version__\s*=\s*\"([^\"]+)", fh.read()).group(1)

setuptools.setup(
    name="pidtree-bcc",
    version=version,
    author="Yelp Security Team",
    author_email="team-security@yelp.com",
    description="eBPF-based intrusion detection and audit logging",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/Yelp/pidtree-bcc",
    packages=setuptools.find_packages(
        exclude=("tests*", "itest*", "packaging*"),
    ),
    include_package_data=True,
    license='BSD 3-clause "New" or "Revised License"',
    scripts=["bin/pidtree-bcc"],
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: BSD License",
        "Operating System :: Linux",
    ],
)
