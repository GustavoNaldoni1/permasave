"""
pms — PermaSave CLI
Install globally with: pip install .
"""
from setuptools import setup

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="pms",
    version="2.1.0",
    author="pms contributors",
    description="PermaSave CLI — store data permanently on the internet",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/your-username/pms-cli",
    py_modules=["pms"],
    python_requires=">=3.6",
    license="MIT",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Utilities",
        "Topic :: Security :: Cryptography",
    ],
    entry_points={
        "console_scripts": [
            "pms=pms:main",
        ],
    },
)
