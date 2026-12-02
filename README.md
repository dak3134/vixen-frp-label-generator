# roll-label-generator

Vixen FRP Roll Label Generator, a Nexus tool at https://nexus.dicor.com/roll-label-generator/

Single-file, fully client-side page (SheetJS, cptable and qrcode-generator are inlined). It reads a Vixen Composites Pergamon packing list (.xls, .xlsx, .xlsm, .csv), lets the user map columns, and prints one US Letter label sheet per roll with QR codes for Item Number, Lot Number and Quantity. No backend, no database, no Sage access, nothing is uploaded or stored.

Deploy: `.\deploy.ps1 roll-label-generator` from C:\dev\github\nexus-ops. The Nexus bar and favicon come from nexus-site.
