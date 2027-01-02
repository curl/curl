#***************************************************************************
#                                  _   _ ____  _
#  Project                     ___| | | |  _ \| |
#                             / __| | | | |_) | |
#                            | (__| |_| |  _ <| |___
#                             \___|\___/|_| \_\_____|
#
# Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
#
# This software is licensed as described in the file COPYING, which
# you should have received as part of this distribution. The terms
# are also available at https://curl.se/docs/copyright.html.
#
# You may opt to use, copy, modify, merge, publish, distribute and/or sell
# copies of the Software, and permit persons to whom the Software is
# furnished to do so, under the terms of the COPYING file.
#
# This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
# KIND, either express or implied.
#
# SPDX-License-Identifier: curl
#
###########################################################################
# Shared between CMakeLists.txt and Makefile.am

BUNDLE = units

# Files referenced from the bundle source
FIRST_C = ../libtest/first.c

# All unit test programs
TESTS_C = \
  unit1300.c \
  unit1302.c \
  unit1303.c \
  unit1304.c \
  unit1305.c \
  unit1307.c \
  unit1309.c \
  unit1323.c \
  unit1330.c \
  unit1395.c \
  unit1397.c \
  unit1399.c \
  unit1601.c \
  unit1602.c \
  unit1603.c \
  unit1606.c \
  unit1607.c \
  unit1608.c \
  unit1614.c \
  unit1620.c \
  unit1625.c \
  unit1626.c \
  unit1627.c \
  unit1636.c \
  unit1650.c \
  unit1651.c \
  unit1652.c \
  unit1653.c \
  unit1654.c \
  unit1655.c \
  unit1656.c \
  unit1657.c \
  unit1658.c \
  unit1660.c \
  unit1661.c \
  unit1663.c \
  unit1664.c \
  unit1666.c \
  unit1667.c \
  unit1668.c \
  unit1669.c \
  unit1674.c \
  unit1675.c \
  unit1676.c \
  unit1693.c \
  unit1694.c \
  unit1699.c \
  unit1731.c \
  unit1961.c \
  unit1979.c \
  unit1980.c \
  unit2413.c \
  unit2600.c \
  unit2601.c \
  unit2602.c \
  unit2603.c \
  unit2604.c \
  unit2605.c \
  unit2606.c \
  unit2607.c \
  unit2608.c \
  unit2640.c \
  unit2641.c \
  unit2642.c \
  unit2643.c \
  unit2646.c \
  unit3200.c \
  unit3205.c \
  unit3211.c \
  unit3212.c \
  unit3213.c \
  unit3214.c \
  unit3216.c \
  unit3219.c \
  unit3227.c \
  unit3230.c \
  unit3271.c \
  unit3300.c \
  unit3301.c \
  unit3302.c \
  unit3303.c \
  unit3304.c \
  unit3306.c \
  unit3307.c \
  unit3308.c \
  unit3309.c \
  unit3400.c \
  unit3459.c \
  unit3903.c \
  unit3918.c \
  unit4048.c \
  unit4781.c \
  unit4782.c \
  unit4997.c \
  unit4998.c \
  unit4999.c
