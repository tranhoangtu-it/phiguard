import {
  APP_VERSION,
  PHI_RULES,
  deidentify,
  detectInputFormat,
  isAstmLis2,
  isNcpdpScriptXml,
  isValidDea,
  isValidJapanMyNumber,
  isValidMedicareMbi,
  isValidNpi,
  isValidSsn,
  isValidVietnamBhyt,
  isValidVietnamCccd,
  isX12Edi,
  listRules,
  processAstmLis2,
  processNcpdpScriptXml,
  processX12Edi,
  reidentify,
  scan,
  utf8ToBase64,
  validateFhirHipaa,
} from "./index.js";

export interface PlaygroundPreset {
  id: string;
  label: string;
  profile: "hipaa" | "vn-byt" | "jp-appi" | "all";
  content: string;
}

const sampleInnerVnXml = `<?xml version="1.0" encoding="UTF-8"?>
<TONG_HOP>
  <MA_LK>BV115-2026-000842</MA_LK>
  <MA_BN>BN26009912</MA_BN>
  <HO_TEN>Nguyen Thi Minh Chau</HO_TEN>
  <NGAY_SINH>19880519</NGAY_SINH>
  <DIA_CHI>142 Nguyen Trai, Phuong Ben Thanh, Quan 1, TP.HCM</DIA_CHI>
  <MA_THE_BHYT>DN4792612345678</MA_THE_BHYT>
  <SO_CCCD>079188012345</SO_CCCD>
  <DIEN_THOAI>0912345678</DIEN_THOAI>
  <NGAY_VAO>202604100830</NGAY_VAO>
  <NGAY_RA>202604141600</NGAY_RA>
  <TEN_BAC_SI>Tran Quoc Bao</TEN_BAC_SI>
</TONG_HOP>`;

export const PLAYGROUND_PRESETS: readonly PlaygroundPreset[] = [
  {
    id: "fhir-r4",
    label: "FHIR R4 Bundle (HIPAA)",
    profile: "hipaa",
    content: JSON.stringify(
      {
        resourceType: "Bundle",
        type: "collection",
        entry: [
          {
            fullUrl: "https://ehr.hospital.local/fhir/Patient/pat-1001",
            resource: {
              resourceType: "Patient",
              id: "pat-1001",
              text: {
                status: "generated",
                div: '<div xmlns="http://www.w3.org/1999/xhtml">Patient: Eleanor Vance, SSN: 123-45-6789, Phone: (415) 555-0192</div>',
              },
              identifier: [
                { system: "http://hl7.org/fhir/sid/us-ssn", value: "123-45-6789" },
                { system: "http://hospital.local/mrn", value: "MRN-88412" },
              ],
              name: [{ family: "Vance", given: ["Eleanor"] }],
              telecom: [
                { system: "phone", value: "(415) 555-0192" },
                { system: "email", value: "eleanor.vance@example.org" },
              ],
              birthDate: "1932-08-14",
              address: [
                {
                  line: ["742 Evergreen Terrace"],
                  city: "Jackson",
                  state: "WY",
                  postalCode: "83001",
                },
              ],
            },
          },
          {
            fullUrl: "https://ehr.hospital.local/fhir/Encounter/enc-2002",
            resource: {
              resourceType: "Encounter",
              id: "enc-2002",
              status: "finished",
              subject: { reference: "Patient/pat-1001", display: "Eleanor Vance" },
              period: { start: "2026-03-01T09:15:00Z", end: "2026-03-04T14:00:00Z" },
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: "hl7v2",
    label: "HL7 v2.5 ADT^A01",
    profile: "hipaa",
    content: [
      "MSH|^~\\&|EPIC|MERCY_HOSP|LABSYS|CENTRAL|202604120930||ADT^A01|MSG0001|P|2.5",
      "PID|1||MRN-99412^^^MERCY^MR||Miller^Sarah^M||19790315|F|||450 Sutter St^^San Francisco^CA^94108||415-555-0144|||||ACCT-77821|123-45-6789",
      "NK1|1|Miller^David^R|SPO|450 Sutter St^^San Francisco^CA^94108|415-555-0199",
      "PV1|1|I|ICU^204^A||||NPI1234567893^Patel^Ananya|||MED|||||||NPI1234567893^Patel^Ananya||VIS-55401|||||||||||||||||||||||||202604120900|202604151130",
      "OBX|1|TX|NOTE||Patient Sarah Miller (SSN 123-45-6789, NPI: 1234567893) stabilized at Memorial Hospital||N|||F",
    ].join("\n"),
  },
  {
    id: "vn-xml",
    label: "Vietnam BHYT QĐ 4750 XML",
    profile: "vn-byt",
    content: [
      '<?xml version="1.0" encoding="UTF-8"?>',
      "<GIAMDINHHS>",
      "  <THONGTINDONVI><MACSKCB>79014</MACSKCB></THONGTINDONVI>",
      "  <THONGTINHOSO>",
      "    <DANHSACHHOSO>",
      "      <HOSO>",
      "        <FILEHOSO>",
      "          <LOAIHOSO>XML1</LOAIHOSO>",
      `          <NOIDUNGFILE>${utf8ToBase64(sampleInnerVnXml)}</NOIDUNGFILE>`,
      "        </FILEHOSO>",
      "      </HOSO>",
      "    </DANHSACHHOSO>",
      "  </THONGTINHOSO>",
      "</GIAMDINHHS>",
    ].join("\n"),
  },
  {
    id: "jp-appi",
    label: "Japan APPI / MyNumber",
    profile: "jp-appi",
    content: [
      "病院名: 東京中央医療センター",
      "患者氏名: 佐藤 健太",
      "カルテ番号: JP-2026-44109",
      "生年月日: 1965-11-22",
      "個人番号: 123456789018",
      "〒100-0005 東京都千代田区丸の内",
      "TEL: 03-5555-0188",
      "担当医: 高橋 美咲",
      "経過: 2026-05-01 外来受診、経過良好。",
    ].join("\n"),
  },
  {
    id: "hl7-cda",
    label: "HL7 C-CDA R2 XML",
    profile: "hipaa",
    content: [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<ClinicalDocument xmlns="urn:hl7-org:v3">',
      '  <templateId root="2.16.840.1.113883.10.20.22.1.1" extension="2015-08-01"/>',
      "  <recordTarget><patientRole>",
      '    <id root="2.16.840.1.113883.4.1" extension="123-45-6789"/>',
      '    <id root="2.16.840.1.113883.19.5" extension="MRN-44901"/>',
      "    <addr><streetAddressLine>450 Sutter St</streetAddressLine><city>Jackson</city><postalCode>83001</postalCode></addr>",
      '    <telecom value="tel:+1-415-555-0192"/>',
      "    <patient><name><given>Eleanor</given><family>Vance</family></name>",
      '      <birthTime value="19320814"/>',
      "    </patient>",
      "  </patientRole></recordTarget>",
      '  <componentOf><encompassingEncounter><effectiveTime><low value="20260301"/><high value="20260305"/></effectiveTime></encompassingEncounter></componentOf>',
      '  <component><structuredBody><component><section><code code="11502-2" codeSystem="2.16.840.1.113883.6.1"/><text>Patient Eleanor Vance (SSN 123-45-6789) HbA1c 6.8%</text></section></component></structuredBody></component>',
      "</ClinicalDocument>",
    ].join("\n"),
  },
  {
    id: "soap-note",
    label: "Clinical SOAP Note (US HIPAA)",
    profile: "hipaa",
    content: [
      "Facility: St. Jude Community Medical Center",
      "Patient: Robert Carter",
      "DOB: 1945-06-10 | MRN: MRN-55190 | SSN: 456-78-9012",
      "Address: 128 Oakwood Ave, Austin, TX 78701 | Phone: (512) 555-0133",
      "Ordering Physician: Dr. Emily Brooks (NPI: 1234567893, DEA: AB1234563)",
      "Encounter Date: 2026-03-14 | Discharge Date: 2026-03-19",
      "Assessment: Patient Robert Carter responded well to therapy. Follow up via https://portal.clinic.local/visit/992 or robert.carter@example.com.",
    ].join("\n"),
  },
  {
    id: "x12-837p",
    label: "ASC X12N 837P EDI Claim (HIPAA)",
    profile: "hipaa",
    content: [
      "ISA*00*          *00*          *ZZ*SUBMITTERID    *ZZ*PAYERID        *260301*0830*^*00501*000000905*0*P*:~",
      "GS*HC*SUBMITTERID*PAYERID*20260301*0830*1*X*005010X222A1~",
      "ST*837*0001*005010X222A1~",
      "BHT*0019*00*BATCH001*20260301*0830*CH~",
      "NM1*IL*1*VANCE*ELEANOR*M***MI*W123456789~",
      "N3*742 EVERGREEN TERRACE*APT 4B~",
      "N4*BOSTON*MA*03601~",
      "DMG*D8*19300412*F~",
      "REF*SY*123456789~",
      "PER*IC*ELEANOR VANCE*TE*6175550199*EM*eleanor@example.org~",
      "CLM*CLAIM9001*420.00***11:B:1*Y*A*Y*Y~",
      "DTP*435*D8*20260301~",
      "DTP*096*D8*20260305~",
      "HI*ABK:E119~",
      "SV1*HC:99214*210.00*UN*1***1~",
      "SE*14*0001~",
      "GE*1*1~",
      "IEA*1*000000905~",
    ].join("\n"),
  },
  {
    id: "ncpdp-newrx",
    label: "NCPDP SCRIPT NewRx XML (e-Rx)",
    profile: "hipaa",
    content: [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<Message xmlns="http://www.ncpdp.org/schema/SCRIPT" version="2017071">',
      "  <Header>",
      "    <SentTime><DateTime>2026-03-01T09:15:00Z</DateTime></SentTime>",
      "  </Header>",
      "  <Body><NewRx>",
      "    <Patient><HumanPatient>",
      "      <Identification>",
      "        <SocialSecurity>123-45-6789</SocialSecurity>",
      "        <MedicalRecordIdentificationNumberEHR>MRN-77410</MedicalRecordIdentificationNumberEHR>",
      "      </Identification>",
      "      <Name><LastName>Vance</LastName><FirstName>Eleanor</FirstName></Name>",
      "      <DateOfBirth><Date>1932-08-14</Date></DateOfBirth>",
      "      <Address><AddressLine1>742 Evergreen Terrace</AddressLine1><City>Jackson</City><State>WY</State><PostalCode>83001</PostalCode></Address>",
      "      <CommunicationNumbers><PrimaryTelephone><Number>415-555-0192</Number></PrimaryTelephone><ElectronicMail>eleanor.vance@example.org</ElectronicMail></CommunicationNumbers>",
      "    </HumanPatient></Patient>",
      "    <Prescriber><NonVeterinarian>",
      "      <Identification><DEANumber>AB1234563</DEANumber><NPINumber>1234567893</NPINumber></Identification>",
      "      <Name><LastName>Brooks</LastName><FirstName>Emily</FirstName></Name>",
      "    </NonVeterinarian></Prescriber>",
      "    <MedicationPrescribed>",
      "      <DrugDescription>Metformin HCl 500 MG Oral Tablet</DrugDescription>",
      "      <DrugCoded><ProductCode><Code>00093104801</Code><Qualifier>ND</Qualifier></ProductCode></DrugCoded>",
      "      <Quantity><Value>60</Value></Quantity>",
      "      <DaysSupply>30</DaysSupply>",
      "      <WrittenDate><Date>2026-03-01</Date></WrittenDate>",
      "      <EffectiveDate><Date>2026-03-05</Date></EffectiveDate>",
      "      <Sig><SigText>Take 1 tablet by mouth twice daily for Eleanor Vance. Call (415) 555-0192 with questions.</SigText></Sig>",
      "      <Diagnosis><Primary><Code>E11.9</Code></Primary></Diagnosis>",
      "    </MedicationPrescribed>",
      "  </NewRx></Body>",
      "</Message>",
    ].join("\n"),
  },
  {
    id: "astm-lis2",
    label: "ASTM LIS2-A2 Lab Analyzer",
    profile: "hipaa",
    content: [
      "H|\\^&|||Mindray^BS-480^1.0|||||||P|LIS2-A2|20260301091500",
      "P|1|PAT-001|MRN-88412|123-45-6789|Vance^Eleanor^M|Thornton|19320814|F||742 Evergreen Terrace^^Jackson^WY^83001||415-555-0192|1234567893^Brooks^Emily",
      "O|1|ORD-9001|LAB-SPEC-442|^^^4548-4^HbA1c^LN|R|20260301100000|20260305113000|||COL-77||||20260305120000|Whole Blood|AB1234563^Brooks^Emily|415-555-0199",
      "R|1|^^^4548-4^HbA1c^LN|6.8|%|4.0-5.6|H||F||OP-Lee|20260305123000|20260305124500|Mindray-01",
      "C|1|L|Patient Eleanor Vance (415-555-0192) fasted 12h before draw|G",
      "L|1|N",
    ].join("\n"),
  },
];

export {
  APP_VERSION,
  PHI_RULES,
  deidentify,
  detectInputFormat,
  isAstmLis2,
  isNcpdpScriptXml,
  isValidDea,
  isValidJapanMyNumber,
  isValidMedicareMbi,
  isValidNpi,
  isValidSsn,
  isValidVietnamBhyt,
  isValidVietnamCccd,
  isX12Edi,
  listRules,
  processAstmLis2,
  processNcpdpScriptXml,
  processX12Edi,
  reidentify,
  scan,
  validateFhirHipaa,
};
