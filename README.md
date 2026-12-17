Common Signing Library with Russian GOST Algorithms support
=======================================
[![Build Status](https://travis-ci.com/i-novus-llc/common-sign-gost.svg?branch=master)](https://travis-ci.com/i-novus-llc/common-sign-gost)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Known Vulnerabilities](https://snyk.io/test/github/i-novus-llc/common-sign-gost/badge.svg)](https://snyk.io/test/github/i-novus-llc/common-sign-gost)

This library is based on *org.apache.santuario:xmlsec* and extends it by GOST 2001 and GOST 2012 256/512 algorithms.

The library allows calculate hash by GOST algorithms, sign files, string, byte arrays and so on, verify digital signatures.
Additionaly, it contains methods to sign requests to SMEV 3 (http://smev3.gosuslugi.ru), Minzdrav IPS (https://portal.egisz.rosminzdrav.ru/materials/11).  

Based on Bouncy Castle libraries.  

Build and requirements
----
Since version 2.1.0 the project is built with JDK 25 (Maven 3.9+) while still producing Java 11 bytecode
(`maven.compiler.release=11`): the runtime baseline stays the same as in the previous releases, so the
artifacts remain usable by projects that have not moved to a newer JDK. The build and the test suite are
verified on JDK 25.
Lombok is wired through `annotationProcessorPaths` of the maven-compiler-plugin because JDK 21+
no longer discovers annotation processors on the classpath.

----
Copyright (C) 2018-2026 I-Novus, LLC
