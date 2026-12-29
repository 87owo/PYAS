VERSION = "3.7.8"
FILE_VERSION = VERSION + ".0"


def create_version_file(output_file="versionfile.txt"):
    import pyinstaller_versionfile

    pyinstaller_versionfile.create_versionfile(
        output_file=output_file,
        version=FILE_VERSION,
        company_name="PYAS Security",
        file_description="PYAS Security Antivirus",
        internal_name="PYAS",
        legal_copyright="Copyright (C) 2020-2027 87owo (PYAS Security). All rights reserved.",
        original_filename="PYAS.exe",
        product_name="PYAS",
    )


if __name__ == "__main__":
    create_version_file()
