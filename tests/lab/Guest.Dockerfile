FROM pvem-vm-boot:local
COPY --chmod=0555 base.qcow2 /disk/base.qcow2
COPY --chmod=0555 guest.py /lab/guest.py
WORKDIR /lab
USER 65534:65534
ENTRYPOINT ["python3","-Bu","/lab/guest.py"]
CMD []
