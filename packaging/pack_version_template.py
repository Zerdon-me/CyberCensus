# -*- coding: utf-8 -*-
"""PyInstaller 版本资源模板（pack_release.py 动态填充版本号后写
version_info.txt）。单独成文件避免模板大括号与代码混淆。"""

VERSION_INFO_TEMPLATE = """# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=({fv}),
    prodvers=({fv}),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '080404b0',
        [StringStruct('CompanyName', 'CyberCensus Project'),
         StringStruct('FileDescription', 'CyberCensus Internet Exposure Mapper'),
         StringStruct('FileVersion', '{pv}'),
         StringStruct('InternalName', 'CyberCensus'),
         StringStruct('LegalCopyright', 'Apache-2.0'),
         StringStruct('OriginalFilename', 'CyberCensus.exe'),
         StringStruct('ProductName', 'CyberCensus'),
         StringStruct('ProductVersion', '{pv}')])
    ]),
    VarFileInfo([VarStruct('Translation', [2052, 1200])])
  ]
)
"""
