#define ZYDIS_STATIC_BUILD
#include <stdio.h>
#include <Zydis/Zydis.h>

#define insert_to_pe_header(pe_header, field, type) \
    (pe_header)->field = *(type*)(&(data[counter])); \
    counter += sizeof(type)

#typedef machine_type int
#define AMD64 0x8664
#define I386  0x014c
#define ARM64 0xAA64
#define ARM_Thumb2 0x01c0
#define Intel_Itanium 0x0200

#pragma pack(push, 1)

typedef struct DOS_Header {
    unsigned short e_magic;
    unsigned char garbage[58];
    unsigned int   e_lfanew;
} DOS_Header;

typedef struct DOS_Stub {
    unsigned short size;
    unsigned char* stub;
} DOS_Stub;

typedef struct COFF_Header {
    unsigned int PE_Signature;
    unsigned short machine;
    unsigned short number_of_sections;
    unsigned int time_date_stamp;
    unsigned int pointer_to_symbol_table;
    unsigned int number_of_symbols;
    unsigned short size_of_optional_header;
    unsigned short characteristics;
} COFF_Header;

typedef struct Standard_COFF_Fields {
    unsigned short magic;
    unsigned char major_linker_version;
    unsigned char minor_linker_version;
    unsigned int size_of_code;
    unsigned int size_of_initialized_data;
    unsigned int size_of_uninitialized_data;
    unsigned int address_of_entry_point;
    unsigned int base_of_code;
    unsigned int base_of_data;
} Standard_COFF_Fields;

typedef struct PE_Header {
    DOS_Header dos_header;
    DOS_Stub dos_stub;
    COFF_Header coff_header;
    Standard_COFF_Fields standard_coff_fields;
} PE_Header;

#pragma pack(pop)

PE_Header parse(unsigned char* data) {
    int counter = 0;
    PE_Header header;
    DOS_Header dos_header;
    for (;counter < sizeof(DOS_Header)/2; counter++) {
        ((unsigned short*)&dos_header)[counter] = ((unsigned short*)data)[counter];
    }

    header.dos_header = dos_header;
    counter = dos_header.e_lfanew; // jump to PE header

    header.dos_stub = (DOS_Stub){ .size = counter-64, .stub = &data[counter-64] };
    
    COFF_Header coff_header;
    insert_to_pe_header(&coff_header, PE_Signature, unsigned int);
    insert_to_pe_header(&coff_header, machine, unsigned short);
    insert_to_pe_header(&coff_header, number_of_sections, unsigned short);
    insert_to_pe_header(&coff_header, time_date_stamp, unsigned int);
    insert_to_pe_header(&coff_header, pointer_to_symbol_table, unsigned int);
    insert_to_pe_header(&coff_header, number_of_symbols, unsigned int);
    insert_to_pe_header(&coff_header, size_of_optional_header, unsigned short);
    insert_to_pe_header(&coff_header, characteristics, unsigned short);
    header.coff_header = coff_header;

    Standard_COFF_Fields standard_coff_fields;
    insert_to_pe_header(&standard_coff_fields, magic, unsigned short);
    insert_to_pe_header(&standard_coff_fields, major_linker_version, unsigned char);
    insert_to_pe_header(&standard_coff_fields, minor_linker_version, unsigned char);
    insert_to_pe_header(&standard_coff_fields, size_of_code, unsigned int);
    insert_to_pe_header(&standard_coff_fields, size_of_initialized_data, unsigned int);
    insert_to_pe_header(&standard_coff_fields, size_of_uninitialized_data, unsigned int);
    insert_to_pe_header(&standard_coff_fields, address_of_entry_point, unsigned int);
    insert_to_pe_header(&standard_coff_fields, base_of_code, unsigned int);
    insert_to_pe_header(&standard_coff_fields, base_of_data, unsigned int);
    header.standard_coff_fields = standard_coff_fields;

    return header;
}

int main() {
    FILE *fptr;
    fptr = fopen("../bin.exe", "rb");

    
    // ZyanU8 data[] = { 
        //     0x48, 0xB8, 0x78,
        //     0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 
        //     0x48, 0x01, 0xD8, 
        //     0xC3 
        // };
        
    unsigned char data[4095];
        
    fread(data, 1, 4096, fptr);

    PE_Header header = parse(data);

    printf("DOS e_magic: 0x%x\n", header.dos_header.e_magic);
    printf("Pointer to PE Header: 0x%x\n", header.dos_header.e_lfanew);
    printf("Dos Stub size: 0x%x\n", header.dos_stub.size);
    printf("PE Signature: 0x%x\n", header.coff_header.PE_Signature);
    printf("Machine: 0x%x\n", header.coff_header.machine);  
    printf("Magic: 0x%x\n", header.standard_coff_fields.magic);
    printf("Size of Code: 0x%x\n", header.standard_coff_fields.size_of_code);  
    printf("Size of Initialized Data: 0x%x\n", header.standard_coff_fields.size_of_initialized_data);
    printf("Size of Uninitialized Data: 0x%x\n", header.standard_coff_fields.size_of_uninitialized_data);
    printf("Address of Entry Point: 0x%x\n", header.standard_coff_fields.address_of_entry_point);
    printf("Base of Code: 0x%x\n", header.standard_coff_fields.base_of_code);  
    printf("Base of Data: 0x%x\n", header.standard_coff_fields.base_of_data);
    fclose(fptr);

    // ZydisDecoder decoder;
    // ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    // ZydisFormatter formatter;
    // ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);

    // ZydisDecodedInstruction instruction;
    // ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    // ZyanUSize offset = 0;
    // char buffer[256];

    // printf("Decoding bytes using Zydis Decoder API:\n\n");

    // while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, data + offset, sizeof(data) - offset,
    //     &instruction, operands))) {
        
    //     ZydisFormatterFormatInstruction(&formatter, &instruction, operands, 
    //         instruction.operand_count_visible, buffer, sizeof(buffer), 0, ZYAN_NULL);

    //     printf("%016llX  %s\n", (unsigned long long)offset, buffer);
    //     offset += instruction.length;
    // }

    return 0;
}