from setuptools import setup, find_packages

setup(
    name="websecure-auditor",
    version="2.0.0",
    description="Web Application Security Auditing Framework",
    long_description="A comprehensive web application security auditing framework with "
                     "plugin-based architecture, real-time scanning, and futuristic GUI.",
    author="WebSecure Labs",
    python_requires=">=3.8",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "flask>=2.3.0",
        "flask-socketio>=5.3.0",
        "requests>=2.31.0",
        "urllib3>=2.0.0",
    ],
    entry_points={
        "console_scripts": [
            "websecure-auditor=cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Security Researchers",
        "Topic :: Security :: Web Application Security",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
)
